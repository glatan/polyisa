// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! シフト・ビット操作（`shift`・`shld`・`bt`・`bsf`・`lzcnt`・BMI1/2・TBM・`popcnt`・`crc32`）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::gpr_alu::{band, bnot, bor, grd_w, gwr_w, rd_w, wr_dst, wr_w};
use super::sse_avx_move::{eqz, nez};
use crate::MapDec;
use crate::decode::{self, Hw, Rm};
use crate::sem::{self, Gpr, eflags_ref, pick, read_cf, szp_bits};

/// シフト量の由来。
#[derive(Clone, Copy)]
pub enum ShiftCnt {
    /// 即値（マスクは実装側）。
    Imm(u32),
    /// 定数 1。
    One,
    /// CL の値。
    Cl,
}

/// シフトの種別。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sh {
    Rol,
    Ror,
    Rcl,
    Rcr,
    Shl,
    Shr,
    /// 8086/8088 のシフト群 /6。全ビット 1 を書く undocumented 命令。
    Setmo,
    Sar,
}

/// SHL/SHR/SAR/ROL/ROR/RCL/RCR。量は 5/6 ビットにマスクし、0 なら
/// 結果・旗とも不変とする。
pub fn shift<B: Backend>(
    b: &mut B,
    op: Sh,
    w: u8,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    cnt: ShiftCnt,
    m16: bool,
) -> Flow<B> {
    match w {
        8 => shift_w::<B, W8>(b, op, rm, d, cnt, m16),
        16 => shift_w::<B, W16>(b, op, rm, d, cnt, m16),
        32 => shift_w::<B, W32>(b, op, rm, d, cnt, m16),
        _ => shift_w::<B, W64>(b, op, rm, d, cnt, m16),
    }
}

#[allow(clippy::too_many_lines)]
fn shift_w<B: Backend, W: Hw>(
    b: &mut B,
    op: Sh,
    rm: &Rm<B::V<W64>>,
    d: &MapDec,
    cnt: ShiftCnt,
    _m16: bool,
) -> Flow<B> {
    // CL のマスクは挙動パラメータ `shift_count`。full は 8086/8088
    // （回数をそのまま反復）、masked は 286 以降の 31/63。
    let mask: u64 = if W::BITS == 64 { 63 } else { 31 };
    let full = b.param::<crate::ShiftCountParam>() == crate::SHIFT_COUNT_FULL;
    let n = match cnt {
        ShiftCnt::Imm(i) => b.konst::<W>(W::from_u128(u128::from(i & mask as u32))),
        ShiftCnt::One => b.konst::<W>(W::from_u128(1)),
        ShiftCnt::Cl => {
            let cl = sem::read8(b, Gpr(1), false);
            let cl: B::V<W32> = b.zext::<W8, W32>(cl);
            let m = b.konst::<W32>(if full { 0xFF } else { mask as u32 });
            let v = b.and::<W32>(cl, m);
            b.trunc::<W32, W>(v)
        }
    };
    // SETMO: 8086/8088 のシフト群 /6。回数 0 以外では全ビット 1 を書き、
    // 論理演算と同じ旗（SZP 更新、CF/OF/AF=0）。回数 0 は結果・旗とも不変。
    if op == Sh::Setmo {
        let x = rd_w::<B, W>(b, rm, d)?;
        let all = b.konst::<W>(W::from_u128((1u128 << W::BITS) - 1));
        let z = b.konst::<W>(W::from_u128(0));
        let nz = b.cmp::<W>(Cmp::Ne, n, z);
        let v = b.select::<W>(nz, all, x);
        wr_w::<B, W>(b, rm, d, v)?;
        let old: B::V<W32> = b.get(eflags_ref());
        let keep = b.konst::<W32>(!sem::FLAG_OSZPCA);
        let cleared = b.and::<W32>(old, keep);
        let szp = szp_bits(b, all);
        let nf = b.or::<W32>(cleared, szp);
        let n32: B::V<W32> = b.trunc::<W, W32>(n);
        let z32 = b.konst::<W32>(0);
        let active = b.cmp::<W32>(Cmp::Ne, n32, z32);
        let assembled = b.select::<W32>(active, nf, old);
        b.set(eflags_ref(), assembled);
        return Ok(());
    }
    let x = rd_w::<B, W>(b, rm, d)?;
    let bits = W::BITS;
    let zw = b.konst::<W>(W::from_u128(0));
    let ow = b.konst::<W>(W::from_u128(1));
    let bw = b.konst::<W>(W::from_u128(u128::from(bits)));
    // 大きい回数への安全なシフト量。bits シフトはバックエンドで 0 を返す。
    let over = b.cmp::<W>(Cmp::LtU, bw, n);
    let nc = b.select::<W>(over, bw, n);
    // RCL/RCR の回数は bits+1 の環。mod は繰り返し減算で求める。
    let b1w = b.konst::<W>(W::from_u128(u128::from(bits + 1)));
    let mut ne = n;
    for _ in 0..28 {
        let lt = b.cmp::<W>(Cmp::LtU, ne, b1w);
        let d1 = b.sub::<W>(ne, b1w);
        ne = b.select::<W>(lt, ne, d1);
    }
    // CF 込みの bits+1 回転に必要な CF の値化。
    let cf0 = read_cf(b);
    let cfv = b.select::<W>(cf0, ow, zw);
    let rot = matches!(op, Sh::Rol | Sh::Ror | Sh::Rcl | Sh::Rcr);
    let v = match op {
        Sh::Shl => b.shl::<W>(x, nc),
        Sh::Shr => b.shr_l::<W>(x, nc),
        Sh::Sar => {
            // 回数が幅を超えるときは全ビット符号になる。
            let bm1 = b.konst::<W>(W::from_u128(u128::from(bits - 1)));
            let ge = b.cmp::<W>(Cmp::LtU, bm1, n);
            let sc = b.select::<W>(ge, bm1, n);
            b.shr_a::<W>(x, sc)
        }
        Sh::Rol | Sh::Ror => {
            let bm = b.konst::<W>(W::from_u128(u128::from(bits - 1)));
            let n_mod = b.and::<W>(n, bm);
            let m = b.sub::<W>(bw, n_mod);
            let l = b.shl::<W>(x, if matches!(op, Sh::Rol) { n_mod } else { m });
            let r = b.shr_l::<W>(x, if matches!(op, Sh::Rol) { m } else { n_mod });
            b.or::<W>(l, r)
        }
        Sh::Rcl => {
            // (v<<ne) | (cf<<(ne-1)) | (v>>(bits+1-ne))。ne=0 なら v。
            let t1 = b.shl::<W>(x, ne);
            let nz = b.cmp::<W>(Cmp::Ne, ne, zw);
            let ne1 = b.sub::<W>(ne, ow);
            let t2s = b.shl::<W>(cfv, ne1);
            let t2 = b.select::<W>(nz, t2s, zw);
            let gt1 = b.cmp::<W>(Cmp::LtU, ow, ne);
            let rr = b.sub::<W>(b1w, ne);
            let t3s = b.shr_l::<W>(x, rr);
            let t3 = b.select::<W>(gt1, t3s, zw);
            let t = b.or::<W>(t1, t2);
            b.or::<W>(t, t3)
        }
        Sh::Rcr => {
            // (v>>ne) | (cf<<(bits-ne)) | (v<<(bits+1-ne))。ne=0 なら v。
            let t1 = b.shr_l::<W>(x, ne);
            let nz = b.cmp::<W>(Cmp::Ne, ne, zw);
            let sm = b.sub::<W>(bw, ne);
            let t2s = b.shl::<W>(cfv, sm);
            let t2 = b.select::<W>(nz, t2s, zw);
            let gt1 = b.cmp::<W>(Cmp::LtU, ow, ne);
            let rr = b.sub::<W>(b1w, ne);
            let t3s = b.shl::<W>(x, rr);
            let t3 = b.select::<W>(gt1, t3s, zw);
            let t = b.or::<W>(t1, t2);
            b.or::<W>(t, t3)
        }
        Sh::Setmo => unreachable!(),
    };
    wr_dst::<B, W>(b, rm, d, v)?;
    if d.nf {
        return Ok(());
    }
    // 旗: 回数が 0 なら据え置き。8088 の実測（SST）に基づく:
    //   CF = 最後に追い出されたビット（RCL/RCR は CF 込みの環から計算）
    //   OF = SHL/ROL/RCL: msb(v)^CF、ROR/RCR: msb(v)^msb-1(v)、
    //        SHR: 回数 1 のとき msb(x)、2 以上で 0、SAR: 0
    //   AF = SHL: v[4]、回転系: 不変、SHR/SAR: 0
    let old: B::V<W32> = b.get(eflags_ref());
    let active = b.cmp::<W>(Cmp::Ne, n, zw);
    let c1 = b.sub::<W>(n, ow);
    let safe_c1 = b.select::<W>(active, c1, zw);
    let topk = b.konst::<W>(W::from_u128(u128::from(bits - 1)));
    let cf_take: B::B = match op {
        Sh::Shl => {
            let s = b.shl::<W>(x, safe_c1);
            let t = b.shr_l::<W>(s, topk);
            let m = b.and::<W>(t, ow);
            b.cmp::<W>(Cmp::Ne, m, zw)
        }
        Sh::Shr => {
            let s = b.shr_l::<W>(x, safe_c1);
            let m = b.and::<W>(s, ow);
            b.cmp::<W>(Cmp::Ne, m, zw)
        }
        Sh::Sar => {
            // 回数が幅を超えるとき最後に出るビットは符号。
            let s = b.shr_l::<W>(x, safe_c1);
            let m = b.and::<W>(s, ow);
            let lt = b.cmp::<W>(Cmp::Ne, m, zw);
            let sg = b.shr_l::<W>(x, topk);
            let sgn = b.and::<W>(sg, ow);
            let sgb = b.cmp::<W>(Cmp::Ne, sgn, zw);
            // n <= bits: n-1 ビット目が最後に出る（n=bits でも msb=符号で一致）。
            let g1 = b.cmp::<W>(Cmp::LtU, n, b1w);
            let t1 = band(b, g1, lt);
            let g2 = b.cmp::<W>(Cmp::LtU, bw, n);
            let t2 = band(b, g2, sgb);
            bor(b, t1, t2)
        }
        Sh::Rol => {
            let m = b.and::<W>(v, ow);
            b.cmp::<W>(Cmp::Ne, m, zw)
        }
        Sh::Ror => {
            let t = b.shr_l::<W>(v, topk);
            let m = b.and::<W>(t, ow);
            b.cmp::<W>(Cmp::Ne, m, zw)
        }
        Sh::Rcl | Sh::Rcr => {
            // bits+1 環の位置 bits に来たビット。
            // rcl: idx = bits-ne（ne<=bits なので負にならない）。
            // rcr: idx = ne==0 ? bits : ne-1。
            let idx = if op == Sh::Rcl {
                b.sub::<W>(bw, ne)
            } else {
                let nz = b.cmp::<W>(Cmp::Ne, ne, zw);
                let d1 = b.sub::<W>(ne, ow);
                b.select::<W>(nz, d1, bw)
            };
            // idx == bits なら CF_in、それ以外は x[idx]。
            let is_t = b.cmp::<W>(Cmp::Eq, idx, bw);
            let s = b.shr_l::<W>(x, idx);
            let m = b.and::<W>(s, ow);
            let xb = b.cmp::<W>(Cmp::Ne, m, zw);
            let nt = bnot(b, is_t);
            let t1 = band(b, nt, xb);
            let t2 = band(b, is_t, cf0);
            bor(b, t1, t2)
        }
        Sh::Setmo => unreachable!(),
    };
    // 80386: バイトシフトで回数が 8 を超えるとき、回数が 8 の倍数
    //（16/24）なら CF に被演算子バイトの端ビットが残る。メモリ
    // 被演算子はアライメント済みワードで読まれるが、端ビットは
    // 被演算子バイト自身から取られる（SST 80386 実測）。
    let cf_take = if W::BITS == 8
        && matches!(op, Sh::Shl | Sh::Shr)
        && b.param::<crate::Shift8OverParam>() == crate::SHIFT8_OVER_EDGE
    {
        let ebit = if matches!(op, Sh::Shl) {
            b.and::<W>(x, ow)
        } else {
            let s = b.shr_l::<W>(x, topk);
            b.and::<W>(s, ow)
        };
        let edgeb = b.cmp::<W>(Cmp::Ne, ebit, zw);
        let eight = b.konst::<W>(W::from_u128(8));
        let gt8 = b.cmp::<W>(Cmp::LtU, eight, n);
        let seven = b.konst::<W>(W::from_u128(7));
        let m8 = b.and::<W>(n, seven);
        let m8z = b.cmp::<W>(Cmp::Ne, m8, zw);
        let m8z = bnot(b, m8z);
        let apply = band(b, gt8, m8z);
        let napp = bnot(b, apply);
        let keep = band(b, napp, cf_take);
        let take = band(b, apply, edgeb);
        bor(b, keep, take)
    } else {
        cf_take
    };
    let cf = pick(b, cf_take, sem::FLAG_CF);
    let v_top = b.shr_l::<W>(v, topk);
    let v_msb = b.and::<W>(v_top, ow);
    let of_take: B::B = match op {
        Sh::Shl | Sh::Rol | Sh::Rcl => {
            let cfvv = b.select::<W>(cf_take, ow, zw);
            let t = b.xor::<W>(v_msb, cfvv);
            b.cmp::<W>(Cmp::Ne, t, zw)
        }
        Sh::Shr => {
            // 実測: 回数 1 のときのみ msb(x)、2 以上は 0。
            let t = b.shr_l::<W>(x, topk);
            let m = b.and::<W>(t, ow);
            let msb_x = b.cmp::<W>(Cmp::Ne, m, zw);
            let is1 = b.cmp::<W>(Cmp::Eq, n, ow);
            band(b, is1, msb_x)
        }
        Sh::Sar => {
            let m = b.and::<W>(v_msb, zw);
            b.cmp::<W>(Cmp::Ne, m, zw)
        }
        Sh::Ror | Sh::Rcr => {
            let k2 = b.konst::<W>(W::from_u128(u128::from(bits - 2)));
            let t2 = b.shr_l::<W>(v, k2);
            let t = b.xor::<W>(v_top, t2);
            let m = b.and::<W>(t, ow);
            b.cmp::<W>(Cmp::Ne, m, zw)
        }
        Sh::Setmo => unreachable!(),
    };
    let of = pick(b, of_take, sem::FLAG_OF);
    // AF: SHL は結果 bit4、SHR/SAR は 0、回転系は不変。
    let af = match op {
        Sh::Shl => {
            let four = b.konst::<W>(W::from_u128(4));
            let t = b.shr_l::<W>(v, four);
            let m = b.and::<W>(t, ow);
            let take = b.cmp::<W>(Cmp::Ne, m, zw);
            pick(b, take, sem::FLAG_AF)
        }
        Sh::Rol | Sh::Ror | Sh::Rcl | Sh::Rcr => {
            let m = b.konst::<W32>(sem::FLAG_AF);
            b.and::<W32>(old, m)
        }
        _ => b.konst::<W32>(0),
    };
    // シフト系は SZP を更新するが、回転系（ROL/ROR/RCL/RCR）は
    // SF/ZF/PF を変えない（SDM: CF と OF のみ）。
    let szp = if rot {
        let m = b.konst::<W32>(sem::FLAG_SF | sem::FLAG_ZF | sem::FLAG_PF);
        b.and::<W32>(old, m)
    } else {
        szp_bits(b, v)
    };
    let clear = b.konst::<W32>(!sem::FLAG_OSZPCA);
    let mut nf = b.and::<W32>(old, clear);
    nf = b.or::<W32>(nf, cf);
    nf = b.or::<W32>(nf, of);
    nf = b.or::<W32>(nf, af);
    nf = b.or::<W32>(nf, szp);
    let n32: B::V<W32> = b.trunc::<W, W32>(n);
    let zero32 = b.konst::<W32>(0);
    let active32 = b.cmp::<W32>(Cmp::Ne, n32, zero32);
    let assembled = b.select::<W32>(active32, nf, old);
    b.set(eflags_ref(), assembled);
    Ok(())
}

fn bsfx_w<B: Backend, W: Hw>(
    b: &mut B,
    msb: bool,
    g: Gpr,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Flow<B> {
    let v = rd_w::<B, W>(b, ea, d)?;
    let zero = b.konst::<W>(W::from_u128(0));
    let one = b.konst::<W>(W::from_u128(1));
    let is_zero = b.cmp::<W>(Cmp::Eq, v, zero);
    let sentinel = b.konst::<W>(W::from_u128(u128::from(W::BITS)));
    let mut acc = sentinel;
    for i in 0..W::BITS {
        let bit = b.konst::<W>(W::from_u128(1u128 << i));
        let t = b.and::<W>(v, bit);
        let set = b.cmp::<W>(Cmp::Ne, t, zero);
        let idx = b.konst::<W>(W::from_u128(u128::from(i)));
        acc = if msb {
            b.select::<W>(set, idx, acc)
        } else {
            let undecided = b.cmp::<W>(Cmp::Eq, acc, sentinel);
            let s_n = b.select::<W>(set, one, zero);
            let u_n = b.select::<W>(undecided, one, zero);
            let both = b.and::<W>(s_n, u_n);
            let take = b.cmp::<W>(Cmp::Ne, both, zero);
            b.select::<W>(take, idx, acc)
        };
    }
    // 入力 0 のときの宛先は挙動パラメータ。dest_zero=0 に、
    // dest_unchanged=保つ。IR 経路では `param` が定数になり枝が畳まれる。
    let zero_dst = b.param::<crate::BsfZeroInputParam>() == crate::BSF_ZERO_INPUT_DEST_ZERO;
    let dst = if zero_dst {
        b.select::<W>(is_zero, zero, acc)
    } else {
        let old = W::get(b, g, d);
        b.select::<W>(is_zero, old, acc)
    };
    W::put(b, g, d, dst);
    let old: B::V<W32> = b.get(eflags_ref());
    let nzf = b.konst::<W32>(!sem::FLAG_ZF);
    let cleared = b.and::<W32>(old, nzf);
    let zon = b.konst::<W32>(sem::FLAG_ZF);
    let zoff = b.konst::<W32>(0);
    let zf = b.select::<W32>(is_zero, zon, zoff);
    let efl = b.or::<W32>(cleared, zf);
    b.set(eflags_ref(), efl);
    Ok(())
}

/// BSF/BSR r, r/m（msb=true で BSR）。
pub fn bsfx<B: Backend>(
    b: &mut B,
    w: u8,
    msb: bool,
    g: Gpr,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Flow<B> {
    match w {
        16 => bsfx_w::<B, W16>(b, msb, g, ea, d),
        64 => bsfx_w::<B, W64>(b, msb, g, ea, d),
        _ => bsfx_w::<B, W32>(b, msb, g, ea, d),
    }
}

/// LZCNT r, r/m。上位から連続する 0 の個数。入力 0 は幅を返して
/// CF=1、結果 0（MSB が立つ）で ZF=1。その他のフラグは保つ。
fn lzcnt_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let v = rd_w::<B, W>(b, ea, d)?;
    let zero = b.konst::<W>(W::from_u128(0));
    // 最上位に立つビットの添字（入力 0 のときは使わない）。
    let mut idx = zero;
    for i in 0..W::BITS {
        let bit = b.konst::<W>(W::from_u128(1u128 << i));
        let t = b.and::<W>(v, bit);
        let set = b.cmp::<W>(Cmp::Ne, t, zero);
        let iv = b.konst::<W>(W::from_u128(u128::from(i)));
        idx = b.select::<W>(set, iv, idx);
    }
    let is_zero = b.cmp::<W>(Cmp::Eq, v, zero);
    let bits = b.konst::<W>(W::from_u128(u128::from(W::BITS)));
    let one = b.konst::<W>(W::from_u128(1));
    let t = b.add::<W>(idx, one);
    let cnt = b.sub::<W>(bits, t);
    let dst = b.select::<W>(is_zero, bits, cnt);
    W::put(b, g, d, dst);
    let is_dst_zero = b.cmp::<W>(Cmp::Eq, dst, zero);
    let old: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(!(sem::FLAG_CF | sem::FLAG_ZF));
    let f = b.and::<W32>(old, mask);
    let cf = pick(b, is_zero, sem::FLAG_CF);
    let zf = pick(b, is_dst_zero, sem::FLAG_ZF);
    let f = b.or::<W32>(f, cf);
    let f = b.or::<W32>(f, zf);
    b.set(eflags_ref(), f);
    Ok(())
}

/// LZCNT r, r/m。
pub fn lzcnt<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    match w {
        16 => lzcnt_w::<B, W16>(b, g, ea, d),
        64 => lzcnt_w::<B, W64>(b, g, ea, d),
        _ => lzcnt_w::<B, W32>(b, g, ea, d),
    }
}

/// VEX.vvvv が指す GPR（BMI の By オペランド）。
fn vvv_g(d: &MapDec) -> Gpr {
    Gpr(d.vex_v)
}

/// BMI の SF/ZF/CF/OF 更新。SF/ZF は結果から、CF は `cf`、
/// OF は常に 0。AF/PF は不定（実値のまま残す）。
fn bmi_flags<B: Backend, W: Hw>(b: &mut B, dst: B::V<W>, cf: B::B) {
    let zero = b.konst::<W>(W::from_u128(0));
    let is_z = b.cmp::<W>(Cmp::Eq, dst, zero);
    let top = b.konst::<W>(W::from_u128(1u128 << (W::BITS - 1)));
    let t = b.and::<W>(dst, top);
    let is_s = b.cmp::<W>(Cmp::Ne, t, zero);
    let old: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(!(sem::FLAG_SF | sem::FLAG_ZF | sem::FLAG_OF | sem::FLAG_CF));
    let f = b.and::<W32>(old, mask);
    let sf = pick(b, is_s, sem::FLAG_SF);
    let f = b.or::<W32>(f, sf);
    let zf = pick(b, is_z, sem::FLAG_ZF);
    let f = b.or::<W32>(f, zf);
    let cfb = pick(b, cf, sem::FLAG_CF);
    let f = b.or::<W32>(f, cfb);
    b.set(eflags_ref(), f);
}

/// 偽の条件値（フラグを必ず 0 にする用途）。
fn fals<B: Backend, W: Hw>(b: &mut B) -> B::B {
    let z = b.konst::<W>(W::from_u128(0));
    b.cmp::<W>(Cmp::Ne, z, z)
}

/// ANDN Gv, By, Ev。`dst = ~src1 & src2`。CF/OF=0。
fn andn_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let s1 = W::get(b, vvv_g(d), d);
    let s2 = rd_w::<B, W>(b, ea, d)?;
    let n = b.not::<W>(s1);
    let r = b.and::<W>(n, s2);
    W::put(b, g, d, r);
    let f = fals::<B, W>(b);
    bmi_flags::<B, W>(b, r, f);
    Ok(())
}

/// ANDN。VEX.W で 32/64。
pub fn andn<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    if w == 64 {
        andn_w::<B, W64>(b, g, ea, d)
    } else {
        andn_w::<B, W32>(b, g, ea, d)
    }
}

/// BEXTR Gv, Ev, By。src2 の [7:0]=開始・[15:8]=長さの
/// ビットフィールドを src1 から取り出す。ZF のみ意味を持ち、
/// CF/OF=0。開始が幅以上なら結果 0、長さがあふれる分は無視。
fn bextr_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let s = rd_w::<B, W>(b, ea, d)?;
    let c = W::get(b, vvv_g(d), d);
    let m8 = b.konst::<W>(W::from_u128(0xFF));
    let start = b.and::<W>(c, m8);
    let c8 = b.konst::<W>(W::from_u128(8));
    let t = b.shr_l::<W>(c, c8);
    let len = b.and::<W>(t, m8);
    // shr_l/shl は幅以上を 0 とする全域関数なので、開始・長さの
    // 範囲外は select せずにそのまま扱える。
    let sh = b.shr_l::<W>(s, start);
    let one = b.konst::<W>(W::from_u128(1));
    let ml = b.shl::<W>(one, len);
    let one2 = b.konst::<W>(W::from_u128(1));
    let mk = b.sub::<W>(ml, one2);
    let r = b.and::<W>(sh, mk);
    W::put(b, g, d, r);
    let f = fals::<B, W>(b);
    bmi_flags::<B, W>(b, r, f);
    Ok(())
}

/// BEXTR。
pub fn bextr<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    if w == 64 {
        bextr_w::<B, W64>(b, g, ea, d)
    } else {
        bextr_w::<B, W32>(b, g, ea, d)
    }
}

/// BLSR(/1)・BLSMSK(/2)・BLSI(/3)。宛先は vvvv。
/// CF は BLSI だけ src!=0、他は src==0。
fn bls_w<B: Backend, W: Hw>(b: &mut B, kind: u8, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let s = rd_w::<B, W>(b, ea, d)?;
    let one = b.konst::<W>(W::from_u128(1));
    let m1 = b.sub::<W>(s, one);
    let r = match kind {
        1 => b.and::<W>(s, m1),
        2 => b.xor::<W>(s, m1),
        _ => {
            let zero = b.konst::<W>(W::from_u128(0));
            let n = b.sub::<W>(zero, s);
            b.and::<W>(s, n)
        }
    };
    W::put(b, vvv_g(d), d, r);
    let zero = b.konst::<W>(W::from_u128(0));
    let cf = if kind == 3 {
        b.cmp::<W>(Cmp::Ne, s, zero)
    } else {
        b.cmp::<W>(Cmp::Eq, s, zero)
    };
    bmi_flags::<B, W>(b, r, cf);
    Ok(())
}

/// BLSR/BLSMSK/BLSI。`kind` は ModRM.reg のグループ番号。
pub fn bls<B: Backend>(b: &mut B, w: u8, kind: u8, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    if w == 64 {
        bls_w::<B, W64>(b, kind, ea, d)
    } else {
        bls_w::<B, W32>(b, kind, ea, d)
    }
}

/// BZHI Gv, Ev, By。index（src2 の下位 8 ビット）以上の
/// ビットをクリアする。index>=幅 で CF=1、結果は src のまま。
fn bzhi_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let s = rd_w::<B, W>(b, ea, d)?;
    let c = W::get(b, vvv_g(d), d);
    let m8 = b.konst::<W>(W::from_u128(0xFF));
    let n = b.and::<W>(c, m8);
    let one = b.konst::<W>(W::from_u128(1));
    let ml = b.shl::<W>(one, n);
    let one2 = b.konst::<W>(W::from_u128(1));
    let mk = b.sub::<W>(ml, one2);
    let r = b.and::<W>(s, mk);
    W::put(b, g, d, r);
    let bits = b.konst::<W>(W::from_u128(u128::from(W::BITS)));
    let cf = b.cmp::<W>(Cmp::GeU, n, bits);
    bmi_flags::<B, W>(b, r, cf);
    Ok(())
}

/// BZHI。
pub fn bzhi<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    if w == 64 {
        bzhi_w::<B, W64>(b, g, ea, d)
    } else {
        bzhi_w::<B, W32>(b, g, ea, d)
    }
}

/// MULX By, Gv, Ev。暗黙の EDX/RDX と src の符号なし乗算で、
/// 下位を vvvv、上位を ModRM.reg へ書く。フラグ不変。
fn vmulx_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let s = rd_w::<B, W>(b, ea, d)?;
    let m = W::get(b, Gpr(2), d);
    let lo = b.mul::<W>(m, s);
    let hi = b.mulhu::<W>(m, s);
    W::put(b, vvv_g(d), d, lo);
    W::put(b, g, d, hi);
    Ok(())
}

/// MULX。
pub fn vmulx<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    if w == 64 {
        vmulx_w::<B, W64>(b, g, ea, d)
    } else {
        vmulx_w::<B, W32>(b, g, ea, d)
    }
}

/// PDEP Gv, By, Ev。src1 の下位ビットを src2 マスクの立ち
/// 位置へ並列配置する。フラグ不変。
fn pdep_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let s = W::get(b, vvv_g(d), d);
    let mk = rd_w::<B, W>(b, ea, d)?;
    let zero = b.konst::<W>(W::from_u128(0));
    let one = b.konst::<W>(W::from_u128(1));
    let mut r = zero;
    let mut si = zero;
    for i in 0..W::BITS {
        let bit = b.konst::<W>(W::from_u128(1u128 << i));
        let m = b.and::<W>(mk, bit);
        let has = b.cmp::<W>(Cmp::Ne, m, zero);
        // マスクの i 番目が立つなら src の si 番目を i に置く。
        let sbit = b.shl::<W>(one, si);
        let sv = b.and::<W>(s, sbit);
        let nz = b.cmp::<W>(Cmp::Ne, sv, zero);
        let place = b.select::<W>(nz, bit, zero);
        let nr = b.or::<W>(r, place);
        r = b.select::<W>(has, nr, r);
        let si1 = b.add::<W>(si, one);
        si = b.select::<W>(has, si1, si);
    }
    W::put(b, g, d, r);
    Ok(())
}

/// PDEP。
pub fn pdep<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    if w == 64 {
        pdep_w::<B, W64>(b, g, ea, d)
    } else {
        pdep_w::<B, W32>(b, g, ea, d)
    }
}

/// PEXT Gv, By, Ev。src1 のうち src2 マスクの立つ位置の
/// ビットを下位へ並列圧縮する。フラグ不変。
fn pext_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let s = W::get(b, vvv_g(d), d);
    let mk = rd_w::<B, W>(b, ea, d)?;
    let zero = b.konst::<W>(W::from_u128(0));
    let one = b.konst::<W>(W::from_u128(1));
    let mut r = zero;
    let mut di = zero;
    for i in 0..W::BITS {
        let bit = b.konst::<W>(W::from_u128(1u128 << i));
        let m = b.and::<W>(mk, bit);
        let has = b.cmp::<W>(Cmp::Ne, m, zero);
        // マスクの i 番目が立つなら src の i 番目を di に置く。
        let sv = b.and::<W>(s, bit);
        let nz = b.cmp::<W>(Cmp::Ne, sv, zero);
        let dbit = b.shl::<W>(one, di);
        let place = b.select::<W>(nz, dbit, zero);
        let nr = b.or::<W>(r, place);
        r = b.select::<W>(has, nr, r);
        let di1 = b.add::<W>(di, one);
        di = b.select::<W>(has, di1, di);
    }
    W::put(b, g, d, r);
    Ok(())
}

/// PEXT。
pub fn pext<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    if w == 64 {
        pext_w::<B, W64>(b, g, ea, d)
    } else {
        pext_w::<B, W32>(b, g, ea, d)
    }
}

/// RORX Gv, Ev, Ib。フラグ不変の右ローテート。
fn rorx_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let s = rd_w::<B, W>(b, ea, d)?;
    let c = (d.imm as u32) % W::BITS;
    let ck = b.konst::<W>(W::from_u128(u128::from(c)));
    let lo = b.shr_l::<W>(s, ck);
    let bits = b.konst::<W>(W::from_u128(u128::from(W::BITS - c)));
    let hi = b.shl::<W>(s, bits);
    let r = b.or::<W>(lo, hi);
    W::put(b, g, d, r);
    Ok(())
}

/// RORX。
pub fn rorx<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    if w == 64 {
        rorx_w::<B, W64>(b, g, ea, d)
    } else {
        rorx_w::<B, W32>(b, g, ea, d)
    }
}

/// SHLX/SHRX/SARX Gv, Ev, By。カウントは src2 を幅で
/// マスクしたもの。フラグ不変。`kind`: 0=shl, 1=shr_l, 2=shr_a。
fn vshiftx_w<B: Backend, W: Hw>(
    b: &mut B,
    kind: u8,
    g: Gpr,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Flow<B> {
    let s = rd_w::<B, W>(b, ea, d)?;
    let c = W::get(b, vvv_g(d), d);
    let m = b.konst::<W>(W::from_u128(u128::from(W::BITS - 1)));
    let cnt = b.and::<W>(c, m);
    let r = match kind {
        0 => b.shl::<W>(s, cnt),
        1 => b.shr_l::<W>(s, cnt),
        _ => b.shr_a::<W>(s, cnt),
    };
    W::put(b, g, d, r);
    Ok(())
}

/// SHLX/SHRX/SARX。
pub fn vshiftx<B: Backend>(
    b: &mut B,
    w: u8,
    kind: u8,
    g: Gpr,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
) -> Flow<B> {
    if w == 64 {
        vshiftx_w::<B, W64>(b, kind, g, ea, d)
    } else {
        vshiftx_w::<B, W32>(b, kind, g, ea, d)
    }
}

/// TZCNT r, r/m（F3 0F BC）。下位から連続する 0 の個数。
/// 入力 0 は幅を返して CF=1、結果 0（LSB が立つ）で ZF=1。
/// その他のフラグは保つ。
fn tzcnt_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let v = rd_w::<B, W>(b, ea, d)?;
    let zero = b.konst::<W>(W::from_u128(0));
    // 最下位に立つビットの添字（入力 0 のときは使わない）。
    let mut idx = zero;
    for i in (0..W::BITS).rev() {
        let bit = b.konst::<W>(W::from_u128(1u128 << i));
        let t = b.and::<W>(v, bit);
        let set = b.cmp::<W>(Cmp::Ne, t, zero);
        let iv = b.konst::<W>(W::from_u128(u128::from(i)));
        idx = b.select::<W>(set, iv, idx);
    }
    let is_zero = b.cmp::<W>(Cmp::Eq, v, zero);
    let bits = b.konst::<W>(W::from_u128(u128::from(W::BITS)));
    let dst = b.select::<W>(is_zero, bits, idx);
    W::put(b, g, d, dst);
    let is_dst_zero = b.cmp::<W>(Cmp::Eq, dst, zero);
    let old: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(!(sem::FLAG_CF | sem::FLAG_ZF));
    let f = b.and::<W32>(old, mask);
    let cf = pick(b, is_zero, sem::FLAG_CF);
    let zf = pick(b, is_dst_zero, sem::FLAG_ZF);
    let f = b.or::<W32>(f, cf);
    let f = b.or::<W32>(f, zf);
    b.set(eflags_ref(), f);
    Ok(())
}

/// TZCNT r, r/m。
pub fn tzcnt<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    match w {
        16 => tzcnt_w::<B, W16>(b, g, ea, d),
        64 => tzcnt_w::<B, W64>(b, g, ea, d),
        _ => tzcnt_w::<B, W32>(b, g, ea, d),
    }
}

/// TBM 群（XOP.9）。宛先は vvvv、ソースは r/m。`kind` は式:
///   0=BLCFILL s&(s+1)  1=BLSFILL s|(s-1)  2=BLCS s|(s+1)
///   3=TZMSK  ~s&(s-1)  4=BLCIC   ~s&(s+1)  5=BLSIC ~s|(s-1)
///   6=T1MSKC ~s|(s+1)  7=BLCI    s|~(s+1)  8=BLCMSK s^(s+1)
/// CF は内部の加減算の桁上がり/借り（+1 形は s+1==0、
/// -1 形は s==0）。SF/ZF は結果、OF=0。
fn tbm_w<B: Backend, W: Hw>(b: &mut B, kind: u8, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let s = rd_w::<B, W>(b, ea, d)?;
    let one = b.konst::<W>(W::from_u128(1));
    let minus = matches!(kind, 1 | 3 | 5);
    let t = if minus {
        b.sub::<W>(s, one)
    } else {
        b.add::<W>(s, one)
    };
    let ns = b.not::<W>(s);
    let nt = b.not::<W>(t);
    let r = match kind {
        0 => b.and::<W>(s, t),
        1 | 2 => b.or::<W>(s, t),
        3 | 4 => b.and::<W>(ns, t),
        5 | 6 => b.or::<W>(ns, t),
        7 => b.or::<W>(s, nt),
        _ => b.xor::<W>(s, t),
    };
    W::put(b, vvv_g(d), d, r);
    let zero = b.konst::<W>(W::from_u128(0));
    let cf = if minus {
        b.cmp::<W>(Cmp::Eq, s, zero)
    } else {
        b.cmp::<W>(Cmp::Eq, t, zero)
    };
    bmi_flags::<B, W>(b, r, cf);
    Ok(())
}

/// TBM グループ命令（BLCFILL/BLSFILL/BLCS/TZMSK/BLCIC/BLSIC/
/// T1MSKC/BLCI/BLCMSK）。`kind` は上の式番号。
pub fn tbm<B: Backend>(b: &mut B, w: u8, kind: u8, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    if w == 64 {
        tbm_w::<B, W64>(b, kind, ea, d)
    } else {
        tbm_w::<B, W32>(b, kind, ea, d)
    }
}

/// TBM BEXTR Gv, Ev, id（XOP.A 0x10）。imm32 の [7:0]=開始
/// ビット・[15:8]=長さのフィールドを src から取り出す。
/// フラグは BMI BEXTR と同じく ZF 意味あり・CF/OF=0。
fn tbextr_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let s = rd_w::<B, W>(b, ea, d)?;
    let c = b.konst::<W>(W::from_u128(d.imm as u128));
    let m8 = b.konst::<W>(W::from_u128(0xFF));
    let start = b.and::<W>(c, m8);
    let c8 = b.konst::<W>(W::from_u128(8));
    let t = b.shr_l::<W>(c, c8);
    let len = b.and::<W>(t, m8);
    // shr_l/shl は幅以上を 0 とする全域関数なので、開始・長さの
    // 範囲外はそのまま扱える。
    let sh = b.shr_l::<W>(s, start);
    let one = b.konst::<W>(W::from_u128(1));
    let ml = b.shl::<W>(one, len);
    let one2 = b.konst::<W>(W::from_u128(1));
    let mk = b.sub::<W>(ml, one2);
    let r = b.and::<W>(sh, mk);
    W::put(b, g, d, r);
    let f = fals::<B, W>(b);
    bmi_flags::<B, W>(b, r, f);
    Ok(())
}

/// TBM BEXTR（imm32 制御形）。
pub fn tbextr<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    if w == 64 {
        tbextr_w::<B, W64>(b, g, ea, d)
    } else {
        tbextr_w::<B, W32>(b, g, ea, d)
    }
}

fn bt_flags<B: Backend>(b: &mut B, bit: B::B) {
    let old: B::V<W32> = b.get(eflags_ref());
    // CF はビット値、OF は未定義（386EX 実測では 0 に落ちる）。
    let clr = b.konst::<W32>(!(sem::FLAG_CF | sem::FLAG_OF));
    let cleared = b.and::<W32>(old, clr);
    let cf = b.konst::<W32>(sem::FLAG_CF);
    let z = b.konst::<W32>(0);
    let on = b.select::<W32>(bit, cf, z);
    let nv = b.or::<W32>(cleared, on);
    b.set(eflags_ref(), nv);
}

fn bt_w<B: Backend, W: Hw>(
    b: &mut B,
    op: u8,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
    n: B::V<W64>,
    mod_at_ea: bool,
) -> Flow<B> {
    // r/m のビット列：メモリなら n/W::BITS 要素分アドレスを進める（負も可）。
    let lg_bits = W::BITS.trailing_zeros();
    let lg_bytes = (W::BITS / 8).trailing_zeros();
    let sh = b.konst::<W64>(u64::from(lg_bits));
    let off = b.shr_a::<W64>(n, sh);
    let bm = b.konst::<W64>(u64::from(W::BITS - 1));
    let idx = b.and::<W64>(n, bm);
    let e2;
    let target = if let Rm::Mem { a, wseg } = ea {
        if mod_at_ea {
            // 386 実モード実測: Ib 形のメモリオペランドはビット列
            // オフセットでアドレスをずらさず、EA 上のオペランドに
            // mod 幅で作用する。
            ea
        } else {
            let bs = b.konst::<W64>(u64::from(lg_bytes));
            let ob = b.shl::<W64>(off, bs);
            match decode::wseg_off(b, *a, *wseg) {
                // 実モード: ずらしたオフセットを折り返して限界検査する。
                Some((off_raw, sv)) => {
                    let (seg, _) = wseg.unwrap();
                    let no = b.add::<W64>(off_raw, ob);
                    let m = if seg & decode::WSEG_32 != 0 {
                        b.konst::<W64>(0xFFFF_FFFF)
                    } else {
                        b.konst::<W64>(0xFFFF)
                    };
                    let a2 = b.and::<W64>(no, m);
                    let na = b.add::<W64>(a2, sv);
                    e2 = Rm::Mem {
                        a: na,
                        wseg: Some((seg, no)),
                    };
                }
                None => {
                    let na = b.add::<W64>(*a, ob);
                    e2 = Rm::Mem { a: na, wseg: *wseg };
                }
            }
            &e2
        }
    } else {
        ea
    };
    let t = rd_w::<B, W>(b, target, d)?;
    let k: B::V<W> = b.trunc::<W64, W>(idx);
    let one = b.konst::<W>(W::from_u128(1));
    let bit = b.shl::<W>(one, k);
    let got = b.and::<W>(t, bit);
    let zero = b.konst::<W>(W::from_u128(0));
    let is_set = b.cmp::<W>(Cmp::Ne, got, zero);
    bt_flags(b, is_set);
    let nv = match op {
        1 => b.or::<W>(t, bit),
        2 => {
            let all = b.konst::<W>(W::from_u128(u128::MAX));
            let nb = b.xor::<W>(bit, all);
            b.and::<W>(t, nb)
        }
        3 => b.xor::<W>(t, bit),
        _ => t,
    };
    if op != 0 {
        wr_w::<B, W>(b, target, d, nv)?;
    }
    Ok(())
}

/// BT/BTS/BTR/BTC。op: 0=BT 1=BTS 2=BTR 3=BTC。n は符号付きビット番号（64bit 値）。
pub fn bt_op<B: Backend>(
    b: &mut B,
    op: u8,
    w: u8,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
    n: B::V<W64>,
    mod_at_ea: bool,
) -> Flow<B> {
    match w {
        16 => bt_w::<B, W16>(b, op, ea, d, n, mod_at_ea),
        64 => bt_w::<B, W64>(b, op, ea, d, n, mod_at_ea),
        _ => bt_w::<B, W32>(b, op, ea, d, n, mod_at_ea),
    }
}

fn shxd_w<B: Backend, W: Hw>(
    b: &mut B,
    left: bool,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Gpr,
    cnt: B::V<W>,
) -> Flow<B> {
    let msk = if W::BITS == 64 { 63u64 } else { 31 };
    let mk = b.konst::<W>(W::from_u128(u128::from(msk)));
    let n = b.and::<W>(cnt, mk);
    let zero = b.konst::<W>(W::from_u128(0));
    let nz = b.cmp::<W>(Cmp::Ne, n, zero);
    // 読み出しは count=0 でも行う: 386 は n==0 でもデストの EA を
    // 検証し、限界違反なら例外になる（SST 80386 実測）。
    let t = rd_w::<B, W>(b, ea, d)?;
    {
        let s = W::get(b, src, d);
        let bits_k = b.konst::<W>(W::from_u128(u128::from(W::BITS)));
        let wm = b.sub::<W>(bits_k, n);
        let one = b.konst::<W>(W::from_u128(1));
        // n > オペランド幅（W16 で 17-31）: 386 実測ではデストが
        // 押し出されて残るのは src の n-16 回転だけになる。
        let (v_norm, cf_norm, v_wide, cf_wide) = if left {
            let a = b.shl::<W>(t, n);
            let x = b.shr_l::<W>(s, wm);
            let vn = b.or::<W>(a, x);
            let cfv = b.shr_l::<W>(t, wm);
            let cf_n = b.and::<W>(cfv, one);
            // rol(src, n-16)
            let k = b.sub::<W>(n, bits_k);
            let bk = b.add::<W>(bits_k, bits_k);
            let k2 = b.sub::<W>(bk, n);
            let sa = b.shl::<W>(s, k);
            let sb = b.shr_l::<W>(s, k2);
            let vw = b.or::<W>(sa, sb);
            // CF は連結値 (t:s) の 2W-n ビット = src の 2W-n ビット。
            let bk2 = b.add::<W>(bits_k, bits_k);
            let cf_i2 = b.sub::<W>(bk2, n);
            let cfv2 = b.shr_l::<W>(s, cf_i2);
            let cf_w = b.and::<W>(cfv2, one);
            (vn, cf_n, vw, cf_w)
        } else {
            let a = b.shr_l::<W>(t, n);
            let x = b.shl::<W>(s, wm);
            let vn = b.or::<W>(a, x);
            let cf_idx = b.sub::<W>(n, one);
            let cfv = b.shr_l::<W>(t, cf_idx);
            let cf_n = b.and::<W>(cfv, one);
            // ror(src, n-16)
            let k = b.sub::<W>(n, bits_k);
            let bk = b.add::<W>(bits_k, bits_k);
            let k2 = b.sub::<W>(bk, n);
            let sa = b.shr_l::<W>(s, k);
            let sb = b.shl::<W>(s, k2);
            let vw = b.or::<W>(sa, sb);
            let cf_idx2 = b.sub::<W>(n, bits_k);
            let cf_idx2 = b.sub::<W>(cf_idx2, one);
            let cfv2 = b.shr_l::<W>(s, cf_idx2);
            let cf_w = b.and::<W>(cfv2, one);
            (vn, cf_n, vw, cf_w)
        };
        let over = b.cmp::<W>(Cmp::GtU, n, bits_k);
        let v0 = b.select::<W>(over, v_wide, v_norm);
        let cf_and = b.select::<W>(over, cf_wide, cf_norm);
        // count=0 でも宛先は書き戻される（値は不変）。32 ビット形では
        // この書き戻しが上位 32 ビットを消す（ホスト CPU 実測）。
        let v = b.select::<W>(nz, v0, t);
        wr_w::<B, W>(b, ea, d, v)?;
        // フラグは count!=0 のときだけ変わる（CF は追い出しビット）。
        b.if_then(nz, |b| {
            // CF: SHLD は元の w-n ビット、SHRD は n-1 ビット。
            let cf = b.cmp::<W>(Cmp::Ne, cf_and, zero);
            let old: B::V<W32> = b.get(eflags_ref());
            let ncf = b.konst::<W32>(!sem::FLAG_CF);
            let cleared = b.and::<W32>(old, ncf);
            let cfm = b.konst::<W32>(sem::FLAG_CF);
            let z32 = b.konst::<W32>(0);
            let on = b.select::<W32>(cf, cfm, z32);
            let efl = b.or::<W32>(cleared, on);
            b.set(eflags_ref(), efl);
            // SZP と OF（n==1 のとき符号変化）。
            let szp = szp_bits::<B, W>(b, v);
            let one_w = b.konst::<W>(W::from_u128(1));
            let n1 = b.cmp::<W>(Cmp::Eq, n, one_w);
            let msb = b.konst::<W>(W::from_u128(u128::from(W::BITS - 1)));
            let so = b.shr_l::<W>(t, msb);
            let sv = b.shr_l::<W>(v, msb);
            let so1 = b.and::<W>(so, one);
            let sv1 = b.and::<W>(sv, one);
            let chg = b.cmp::<W>(Cmp::Ne, so1, sv1);
            let ofm = b.konst::<W32>(sem::FLAG_OF);
            let ones32 = b.konst::<W32>(0xffff_ffff);
            let o1 = b.select::<W32>(n1, ofm, z32);
            let o2 = b.select::<W32>(chg, ones32, z32);
            let of = b.and::<W32>(o1, o2);
            let old2: B::V<W32> = b.get(eflags_ref());
            let mask = sem::FLAG_OF | sem::FLAG_SF | sem::FLAG_ZF | sem::FLAG_PF;
            let nm = b.konst::<W32>(!mask);
            let keep = b.and::<W32>(old2, nm);
            let efl2 = b.or::<W32>(keep, szp);
            let efl3 = b.or::<W32>(efl2, of);
            b.set(eflags_ref(), efl3);
            Ok(())
        })?;
    }
    Ok(())
}

/// SHLD/SHRD。left=true で SHLD。cnt は幅 W の値（CL または即値）。
pub fn shxd<B: Backend>(
    b: &mut B,
    left: bool,
    w: u8,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
    src: Gpr,
    cnt: ShiftCnt,
) -> Flow<B> {
    // 即値/CL を幅 W の値として供給。CL は上位を切る。
    match w {
        16 => {
            let c = cnt_v::<B, W16>(b, cnt, d);
            shxd_w::<B, W16>(b, left, ea, d, src, c)
        }
        64 => {
            let c = cnt_v::<B, W64>(b, cnt, d);
            shxd_w::<B, W64>(b, left, ea, d, src, c)
        }
        _ => {
            let c = cnt_v::<B, W32>(b, cnt, d);
            shxd_w::<B, W32>(b, left, ea, d, src, c)
        }
    }
}

fn cnt_v<B: Backend, W: Hw>(b: &mut B, cnt: ShiftCnt, d: &MapDec) -> B::V<W> {
    match cnt {
        ShiftCnt::Cl => {
            // CL。
            let cl = W8::get(b, Gpr(1), d);
            b.zext::<W8, W>(cl)
        }
        ShiftCnt::One => b.konst::<W>(W::from_u128(1)),
        ShiftCnt::Imm(i) => b.konst::<W>(W::from_u128(u128::from(i))),
    }
}

/// CRC32（CRC32C、反射多項式 0x82F63B78）。`ebits` は被演算子幅
/// （8/16/32/64）。初期値は dst の下位 32 ビット。
pub fn crc32<B: Backend>(
    b: &mut B,
    ebits: u32,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let dst = decode::reg(d);
    let src: B::V<W64> = match ebits {
        8 => {
            let v: B::V<W8> = decode::rd8(b, ea, d)?;
            b.zext::<W8, W64>(v)
        }
        16 => {
            let v: B::V<W16> = decode::rd16(b, ea)?;
            b.zext::<W16, W64>(v)
        }
        32 => {
            let v: B::V<W32> = decode::rd32(b, ea)?;
            b.zext::<W32, W64>(v)
        }
        _ => decode::rd64(b, ea)?,
    };
    let dst64 = grd_w::<B, W64>(b, dst, d);
    let init: B::V<W32> = b.trunc::<W64, W32>(dst64);
    let poly = b.konst::<W32>(0x82F6_3B78);
    let mut crc = init;
    let nbytes = ebits / 8;
    for i in 0..nbytes {
        let sh = b.konst::<W64>(u64::from(i * 8));
        let __h13 = b.shr_l::<W64>(src, sh);
        let __h12 = b.konst::<W64>(0xFF);
        let byte = b.and::<W64>(__h13, __h12);
        let b32: B::V<W32> = b.trunc::<W64, W32>(byte);
        crc = b.xor::<W32>(crc, b32);
        for _ in 0..8 {
            let __h14 = b.konst::<W32>(1);
            let lsb = b.and::<W32>(crc, __h14);
            let __h15 = b.konst::<W32>(1);
            let shifted = b.shr_l::<W32>(crc, __h15);
            let x = b.xor::<W32>(shifted, poly);
            let has = nez::<B, W32>(b, lsb);
            crc = b.select::<W32>(has, x, shifted);
        }
    }
    let r = b.zext::<W32, W64>(crc);
    gwr_w::<B, W64>(b, dst, d, r);
    Ok(())
}

/// POPCNT。`w` 幅の被演算子の立ちビット数を dst へ書く。
/// 結果が 0 なら ZF、他の状態旗は 0。
pub fn popcnt<B: Backend>(
    b: &mut B,
    w: u8,
    reg: Gpr,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
) -> Result<(), B::Exit> {
    let v: B::V<W64> = match w {
        16 => {
            let x: B::V<W16> = decode::rd16(b, ea)?;
            b.zext::<W16, W64>(x)
        }
        64 => decode::rd64(b, ea)?,
        _ => {
            let x: B::V<W32> = decode::rd32(b, ea)?;
            b.zext::<W32, W64>(x)
        }
    };
    let mut acc = b.konst::<W64>(0);
    for i in 0..u32::from(w) {
        let ksh = b.konst::<W64>(u64::from(i));
        let sh = b.shr_l::<W64>(v, ksh);
        let __h16 = b.konst::<W64>(1);
        let bit = b.and::<W64>(sh, __h16);
        acc = b.add::<W64>(acc, bit);
    }
    match w {
        64 => gwr_w::<B, W64>(b, reg, d, acc),
        16 => {
            let a16: B::V<W16> = b.trunc::<W64, W16>(acc);
            gwr_w::<B, W16>(b, reg, d, a16);
        }
        _ => {
            let a32: B::V<W32> = b.trunc::<W64, W32>(acc);
            gwr_w::<B, W32>(b, reg, d, a32);
        }
    }
    // ZF=結果 0、他の状態旗は 0。
    let zf = eqz::<B, W64>(b, acc);
    let f: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(
        sem::FLAG_CF | sem::FLAG_ZF | sem::FLAG_SF | sem::FLAG_OF | sem::FLAG_AF | sem::FLAG_PF,
    );
    let __h17 = b.not::<W32>(mask);
    let kept = b.and::<W32>(f, __h17);
    let __h23 = pick(b, zf, sem::FLAG_ZF);
    let v = b.or::<W32>(kept, __h23);
    b.set(eflags_ref(), v);
    Ok(())
}
