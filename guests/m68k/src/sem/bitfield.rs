// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k（68020 以降）のビットフィールド命令群である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::super::ea::{self, Ea};
use super::state::{D, ccr_ref, drd, dwr, ext_bit, ext_reg, if_then, illegal, sr_bit};

// ---- D2: 68020 ビットフィールド命令 ----

/// ビットフィールド命令の動作種別。
#[derive(Clone, Copy)]
pub(super) enum BfOp {
    Tst,
    Chg,
    Clr,
    Set,
    Extu,
    Exts,
    Ffo,
    Ins,
}

/// ext 語からフィールドの offset/width を取り出す。
/// ext[11]=Do（offset が Dn[ext[8:6]]）、ext[5]=Dw（width が
/// Dn[ext[2:0]]）。即値 width 0 は 32。レジスタ width は mod 32
/// で 0 → 32。offset のレジスタ指定は Dn 全体。
// Ref: SPEC-M68K-UM (MC68020) §Bit Field Instructions.
fn bf_ow<B: Backend>(b: &mut B, ew: B::V<W16>) -> (B::V<W32>, B::V<W32>) {
    let e32 = b.zext::<W16, W32>(ew);
    let off_imm = {
        let s = b.konst::<W32>(6);
        let t = b.shr_l(e32, s);
        let m = b.konst::<W32>(31);
        b.and(t, m)
    };
    let off_rn = {
        let s = b.konst::<W32>(6);
        let t = b.shr_l(e32, s);
        let m = b.konst::<W32>(7);
        b.and(t, m)
    };
    let off_rv = b.get_indexed(ea::d_array(), off_rn);
    let is_do = ext_bit(b, e32, 11);
    let off = b.select(is_do, off_rv, off_imm);
    let wid_imm = {
        let m = b.konst::<W32>(31);
        b.and(e32, m)
    };
    let wid_rn = {
        let m = b.konst::<W32>(7);
        b.and(e32, m)
    };
    let wid_rv0 = b.get_indexed(ea::d_array(), wid_rn);
    let wmask = b.konst::<W32>(31);
    let wid_rv = b.and(wid_rv0, wmask);
    let is_dw = ext_bit(b, e32, 5);
    let wid0 = b.select(is_dw, wid_rv, wid_imm);
    let wz = b.konst::<W32>(0);
    let is_w0 = b.cmp(Cmp::Eq, wid0, wz);
    let w32 = b.konst::<W32>(32);
    let wid = b.select(is_w0, w32, wid0);
    (off, wid)
}

/// `wid` ビット幅の下位マスク。shl が全幅シフトを 0 と定義する
/// ため wid==32 で (1<<32)-1 = 0-1 = 全 1。
fn bf_mask<B: Backend>(b: &mut B, wid: B::V<W32>) -> B::V<W32> {
    let one = b.konst::<W32>(1);
    let s = b.shl(one, wid);
    let o = b.konst::<W32>(1);
    b.sub(s, o)
}

/// 32 ビット左ローテート。`c` は 0..31。
fn rol32<B: Backend>(b: &mut B, v: B::V<W32>, c: B::V<W32>) -> B::V<W32> {
    let l = b.shl(v, c);
    let w = b.konst::<W32>(32);
    let rc = b.sub(w, c);
    let r = b.shr_l(v, rc);
    b.or(l, r)
}

/// 32 ビット右ローテート。`c` は 0..31。
fn ror32<B: Backend>(b: &mut B, v: B::V<W32>, c: B::V<W32>) -> B::V<W32> {
    let r = b.shr_l(v, c);
    let w = b.konst::<W32>(32);
    let lc = b.sub(w, c);
    let l = b.shl(v, lc);
    b.or(r, l)
}

/// `v` の MSB（bit31）が立っているか。
fn msb_of<B: Backend>(b: &mut B, v: B::V<W32>) -> B::B {
    let m = b.konst::<W32>(0x8000_0000);
    let t = b.and(v, m);
    let z = b.konst::<W32>(0);
    b.cmp(Cmp::Ne, t, z)
}

/// ext[14:12] の Dn に値を書き込む。
fn set_dst<B: Backend>(b: &mut B, ew: B::V<W32>, v: B::V<W32>) {
    let n = ext_reg(b, ew, 12);
    b.set_indexed(ea::d_array(), n, v);
}

/// `x` の MSB からの先頭 0 ビット数（x==0 で 32）。
fn clz32<B: Backend>(b: &mut B, mut x: B::V<W32>) -> B::V<W32> {
    // 二分探索: 上位 (32 - sh) ビットが 0 なら sh を加算して
    // x を sh 左シフト。
    let mut n = b.konst::<W32>(0);
    for sh in [16u32, 8, 4, 2, 1] {
        let shv = b.konst::<W32>(32 - sh);
        let hi = b.shr_l(x, shv);
        let z = b.konst::<W32>(0);
        let empty = b.cmp(Cmp::Eq, hi, z);
        let kv = b.konst::<W32>(sh);
        let n1 = b.select(empty, kv, z);
        n = b.add(n, n1);
        let sl = b.konst::<W32>(sh);
        let xs = b.shl(x, sl);
        x = b.select(empty, xs, x);
    }
    n
}

/// フィールド値（下位右詰め）の先頭ゼロ数をフィールド先頭からの
/// 相対位置に直す。
fn ffo_val<B: Backend>(b: &mut B, field: B::V<W32>, wid: B::V<W32>) -> B::V<W32> {
    let clz = clz32(b, field);
    // フィールドは上位 wid ビットに左詰めされているので、
    // clz(field) からフィールド外の (32 - width) を引く。
    let w = b.konst::<W32>(32);
    let pad = b.sub(w, wid);
    b.sub(clz, pad)
}

/// 回転後レジスタ値 `old`（MSB 左詰めフィールド形式）の上位
/// `wid` ビットを `new` で置き換える。
fn merge_field<B: Backend>(b: &mut B, old: B::V<W32>, new: B::V<W32>, wid: B::V<W32>) -> B::V<W32> {
    // 保存部: old を wid 左へ、その後 wid 右へ戻す（上位 wid
    // ビットを 0 クリア）。shl が全幅シフトを全域 0 と定義する
    // ため wid==32 でも正しく 0 になる。
    let t = b.shl(old, wid);
    let kept = b.shr_l(t, wid);
    b.or(new, kept)
}

/// BFINS の挿入フィールドを Dn の下位 wid ビットから作る
/// （MSB 左詰め形式）。
fn field_ins<B: Backend>(b: &mut B, v: B::V<W32>, wid: B::V<W32>) -> B::V<W32> {
    let m = bf_mask(b, wid);
    let vm = b.and(v, m);
    let w = b.konst::<W32>(32);
    let sh = b.sub(w, wid);
    b.shl(vm, sh)
}

/// bf 系の旗をフィールド値（MSB 左詰め・width ビット）から
/// 更新する。N=フィールド MSB、Z=フィールド==0、V/C=0、X 不変。
fn bf_flags<B: Backend>(b: &mut B, field: B::V<W32>, wid: B::V<W32>) {
    let m = bf_mask(b, wid);
    let w = b.konst::<W32>(32);
    let sh = b.sub(w, wid);
    let fv = b.shr_l(field, sh);
    let fm = b.and(fv, m);
    let z = b.konst::<W32>(0);
    let is_z = b.cmp(Cmp::Eq, fm, z);
    let is_n = msb_of(b, field);
    let ccr = b.get(ccr_ref());
    // N/Z 更新、V/C 0、X と上位予約は保持。
    let keep = {
        let km = b.konst::<W8>(0x1F & !(0b0111));
        b.and(ccr, km)
    };
    let nk = b.konst::<W8>(1 << sr_bit::N);
    let zk = b.konst::<W8>(1 << sr_bit::Z);
    let z8 = b.konst::<W8>(0);
    let n8 = b.select(is_n, nk, z8);
    let zf = b.select(is_z, zk, z8);
    let nz = b.or(n8, zf);
    let out = b.or(keep, nz);
    b.set(ccr_ref(), out);
}

/// bf 系 8 命令。<ea> は Dn またはメモリ（An 直・即値は不可。
/// Tst/Extu/Exts/Ffo は PC 相対可）。
// Ref: SPEC-M68K-UM (MC68020) §Bit Field Instructions.
pub(super) fn bf<B: Backend>(b: &mut B, w: u64, pc: u64, op: BfOp) -> Flow<B> {
    let emode = ea::ea_mode(w);
    let ereg = ea::ea_reg(w);
    let ok = match op {
        BfOp::Tst | BfOp::Extu | BfOp::Exts | BfOp::Ffo => emode != 1 && !(emode == 7 && ereg == 4),
        _ => emode != 1 && !(emode == 7 && ereg >= 2),
    };
    if !ok {
        return Err(illegal(b));
    }
    let ew16 = ea::ext_w16(b, pc + 2)?;
    let ew = b.zext::<W16, W32>(ew16);
    let (off, wid) = bf_ow(b, ew16);
    let msk = bf_mask(b, wid);
    if emode == 0 {
        // ---- Dn 形式: フィールドは off mod 32 から wid ビット ----
        let rn = ereg;
        let regv = b.get(D(rn).state());
        let k31 = b.konst::<W32>(31);
        let ro = b.and(off, k31);
        // フィールド抽出: rol(regv, ro) の上位 wid ビット。
        let rol = rol32(b, regv, ro);
        let w32c = b.konst::<W32>(32);
        let fw = b.sub(w32c, wid);
        let field = b.shr_l(rol, fw);
        let fmsb = b.shl(field, fw);
        bf_flags(b, fmsb, wid);
        match op {
            BfOp::Tst => {}
            BfOp::Extu => set_dst(b, ew, field),
            BfOp::Exts => {
                // フィールド MSB が立つときだけ符号拡張。
                let fsgn = msb_of(b, fmsb);
                let nm = b.not(msk);
                let sx = b.or(field, nm);
                let v = b.select(fsgn, sx, field);
                set_dst(b, ew, v);
            }
            BfOp::Chg | BfOp::Clr | BfOp::Set | BfOp::Ins => {
                let newf = match op {
                    BfOp::Chg => {
                        let nf = b.not(field);
                        b.and(nf, msk)
                    }
                    BfOp::Clr => b.konst::<W32>(0),
                    BfOp::Set => msk,
                    BfOp::Ins => {
                        let src_n = ext_reg(b, ew, 12);
                        let sv = b.get_indexed(ea::d_array(), src_n);
                        let v = b.and(sv, msk);
                        // 旗は挿入フィールドから。
                        let f = field_ins(b, sv, wid);
                        bf_flags(b, f, wid);
                        v
                    }
                    _ => unreachable!(),
                };
                // MSB 左詰めにして差し替え、逆回転で元位置へ。
                let newf_msb = {
                    let s = b.sub(w32c, wid);
                    b.shl(newf, s)
                };
                let newv = merge_field(b, rol, newf_msb, wid);
                let rv = ror32(b, newv, ro);
                b.set(D(rn).state(), rv);
            }
            BfOp::Ffo => {
                // 結果 = フィールドオフセット + フィールド内位置。
                let rel = ffo_val(b, field, wid);
                let fv = b.add(off, rel);
                let z = b.konst::<W32>(0);
                let is_f0 = b.cmp(Cmp::Eq, field, z);
                // 全 0 → offset + width。
                let sum = b.add(off, wid);
                let v = b.select(is_f0, sum, fv);
                set_dst(b, ew, v);
            }
        }
        return Ok(());
    }
    // ---- メモリ形式: バイト単位 ----
    let (e, _n) = ea::eval(b, emode, ereg, 1, pc + 4)?;
    let ea64 = match e {
        Ea::Addr(a) => a,
        _ => unreachable!("bf メモリ形式は Addr"),
    };
    // バイトオフセット = off >> 3（符号付き）。
    let three = b.konst::<W32>(3);
    let boff = b.shr_a(off, three);
    let boff64 = b.sext::<W32, W64>(boff);
    let base = b.add(ea64, boff64);
    let sbit = {
        let k7 = b.konst::<W32>(7);
        b.and(off, k7)
    };
    // nbytes = ceil((sbit + wid) / 8) — 最大 5。
    let nbytes = {
        let t = b.add(sbit, wid);
        let k7 = b.konst::<W32>(7);
        let t2 = b.add(t, k7);
        let k3 = b.konst::<W32>(3);
        b.shr_l(t2, k3)
    };
    // 最大 5 バイト読んで左詰め 40 ビットバッファにする。
    let rd = drd(b);
    let mut buf = b.konst::<W64>(0);
    for i in 0..5u32 {
        let iv = b.konst::<W64>(u64::from(i));
        let ai = b.add(base, iv);
        let byte8 = b.load::<W8>(ai, rd)?;
        let bv = b.zext::<W8, W64>(byte8);
        let sh8 = b.konst::<W64>(8 * u64::from(4 - i));
        let sv = b.shl(bv, sh8);
        buf = b.or(buf, sv);
    }
    // 抽出: shamt = 40 - sbit - wid（左詰め表現）。
    let k40 = b.konst::<W64>(40);
    let sbit64 = b.zext::<W32, W64>(sbit);
    let wid64 = b.zext::<W32, W64>(wid);
    let tmp = b.sub(k40, sbit64);
    let shamt = b.sub(tmp, wid64);
    let f64 = b.shr_l(buf, shamt);
    let msk64 = {
        let one = b.konst::<W64>(1);
        let s = b.shl(one, wid64);
        let o = b.konst::<W64>(1);
        b.sub(s, o)
    };
    let fv64 = b.and(f64, msk64);
    let field = b.trunc::<W64, W32>(fv64);
    let fmsb = {
        let w = b.konst::<W32>(32);
        let s = b.sub(w, wid);
        b.shl(field, s)
    };
    bf_flags(b, fmsb, wid);
    match op {
        BfOp::Tst => {}
        BfOp::Extu => set_dst(b, ew, field),
        BfOp::Exts => {
            let fsgn = msb_of(b, fmsb);
            let nm = b.not(msk);
            let sx = b.or(field, nm);
            let v = b.select(fsgn, sx, field);
            set_dst(b, ew, v);
        }
        BfOp::Ffo => {
            let rel = ffo_val(b, field, wid);
            let fv = b.add(off, rel);
            let z = b.konst::<W32>(0);
            let is_f0 = b.cmp(Cmp::Eq, field, z);
            let sum = b.add(off, wid);
            let v = b.select(is_f0, sum, fv);
            set_dst(b, ew, v);
        }
        BfOp::Chg | BfOp::Clr | BfOp::Set | BfOp::Ins => {
            let newf = match op {
                BfOp::Chg => {
                    let nf = b.not(field);
                    b.and(nf, msk)
                }
                BfOp::Clr => b.konst::<W32>(0),
                BfOp::Set => msk,
                BfOp::Ins => {
                    let src_n = ext_reg(b, ew, 12);
                    let sv = b.get_indexed(ea::d_array(), src_n);
                    let v = b.and(sv, msk);
                    let f = field_ins(b, sv, wid);
                    bf_flags(b, f, wid);
                    v
                }
                _ => unreachable!(),
            };
            // buf の [sbit, sbit+wid) を newf に置き換えて書き戻す。
            let newf64 = b.zext::<W32, W64>(newf);
            let nf_pos = b.shl(newf64, shamt);
            let mpos = b.shl(msk64, shamt);
            let keep_mask = b.not(mpos);
            let kept = b.and(buf, keep_mask);
            let nbuf = b.or(kept, nf_pos);
            // nbytes バイトだけ書き戻す。
            let wr = dwr(b);
            for i in 0..5u32 {
                let sh64 = b.konst::<W64>(8 * u64::from(4 - i));
                let bshift = b.shr_l(nbuf, sh64);
                let byte8 = b.trunc::<W64, W8>(bshift);
                let iv = b.konst::<W64>(u64::from(i));
                let ai = b.add(base, iv);
                let take = {
                    let k = b.konst::<W32>(i);
                    b.cmp(Cmp::LtU, k, nbytes)
                };
                if_then(b, take, |bb| {
                    bb.store::<W8>(ai, byte8, wr)?;
                    Ok(())
                })?;
            }
        }
    }
    Ok(())
}
