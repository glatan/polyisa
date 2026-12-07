// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! VAX のオペランド指定子評価・メモリ読み書き・分岐変位計算である。

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_sem::{Backend as _, ExceptionKind, GuestException, W8, W16, W32, W64, W128};

use crate::specifier::{self, Fetched, Legality, OpTy, Opnd, Spec, Width};
use crate::{Insn, reg};

use super::state::{DRD, DWR, r_get, r_set, scb};

// ---- オペランド指定子の評価 ----

/// 指定子評価の結果。`.r/.m` は `read` で値を読み、`.w/.m` は
/// `write` で値を書き、`.a` は `loc_addr` の値がオペランド、
/// `.v` は Reg/Mem いずれの基底も取るフィールドの足場として残す。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Loc {
    /// レジスタ内。4 バイトを超える幅は連続レジスタに跨る。
    Reg(u8),
    /// メモリ上（実効アドレス）。
    Mem(u32),
    /// 値自身（短リテラル・即値）。`addr` は指定子拡張の位置 —
    /// .a/.v での評価と、.w/.m への書き込み先（建築上
    /// UNPREDICTABLE の決定的な選択）に使う。
    Val { v: u128, addr: u32 },
}

/// bis/bic/xor の結合子（値と mask → 結果）。
pub(super) fn bit_op(insn: Insn, v: u128, m: u128) -> u128 {
    match insn {
        Insn::Bisb2 | Insn::Bisb3 | Insn::Bisw2 | Insn::Bisw3 | Insn::Bisl2 | Insn::Bisl3 => v | m,
        Insn::Bicb2 | Insn::Bicb3 | Insn::Bicw2 | Insn::Bicw3 | Insn::Bicl2 | Insn::Bicl3 => v & !m,
        _ => v ^ m,
    }
}

/// データ幅のビットマスク。
pub(super) fn mask_w(w: Width) -> u128 {
    let n = w.bytes();
    if n >= 16 {
        u128::MAX
    } else {
        (1u128 << (n * 8)) - 1
    }
}

/// レジスタファイルの `w` 幅の読み出し。4 バイトを超える幅は
/// 連続レジスタを連結する。r15 を越える分は r0 へ折り返す
/// （建築上 UNPREDICTABLE の決定的な選択）。
pub(super) fn reg_read(b: &InterpBackend, r: u8, w: Width) -> u128 {
    let mut v = 0u128;
    for i in 0..w.bytes().max(4) / 4 {
        v |= u128::from(r_get(b, r.wrapping_add(i as u8) & 0xf)) << (32 * i);
    }
    v & mask_w(w)
}

/// レジスタファイルへの `w` 幅の書き込み。部分幅は指定のバイト
/// だけを変えて残りを保存する。
pub(super) fn reg_write(b: &mut InterpBackend, r: u8, w: Width, v: u128) {
    match w.bytes() {
        1 => r_set(b, r, (r_get(b, r) & !0xff) | u32::from(v as u8)),
        2 => r_set(b, r, (r_get(b, r) & !0xffff) | u32::from(v as u16)),
        n => {
            for i in 0..n / 4 {
                r_set(b, r.wrapping_add(i as u8) & 0xf, (v >> (32 * i)) as u32);
            }
        }
    }
}

/// メモリから `n` バイトを読む（1/2/4/8/16）。
pub(crate) fn load(b: &mut InterpBackend, addr: u32, n: u32) -> Result<u128, InterpExit> {
    let a = u64::from(addr);
    Ok(match n {
        1 => u128::from(b.load::<W8>(a, DRD)?),
        2 => u128::from(b.load::<W16>(a, DRD)?),
        4 => u128::from(b.load::<W32>(a, DRD)?),
        8 => u128::from(b.load::<W64>(a, DRD)?),
        _ => b.load::<W128>(a, DRD)?,
    })
}

/// メモリへ `n` バイトを書く（1/2/4/8/16）。
pub(crate) fn store(b: &mut InterpBackend, addr: u32, n: u32, v: u128) -> Result<(), InterpExit> {
    let a = u64::from(addr);
    match n {
        1 => b.store::<W8>(a, v as u8, DWR),
        2 => b.store::<W16>(a, v as u16, DWR),
        4 => b.store::<W32>(a, v as u32, DWR),
        8 => b.store::<W64>(a, v as u64, DWR),
        _ => b.store::<W128>(a, v, DWR),
    }
}

/// アドレスを生産する指定子の評価（index の基底・.a 系の中身）。
/// `sz` はオペランドのデータ型のバイト数（自動増減の刻み）。
/// `start`/`end` はこの指定子の先頭・終端の絶対アドレスで、
/// PC 相対の基底は `end`。
// Ref: SPEC-VAX-ARM（アドレッシングモードの章）.
fn eval_addr(
    b: &mut InterpBackend,
    s: &Spec,
    sz: u32,
    _start: u32,
    end: u32,
) -> Result<u32, InterpExit> {
    let pc = reg::PC as u8;
    Ok(match s {
        Spec::RegDef(r) => r_get(b, *r),
        Spec::AutoDec(r) => {
            // 使う前にオペランドのデータ型ぶん引く。
            let a = r_get(b, *r).wrapping_sub(sz);
            r_set(b, *r, a);
            a
        }
        Spec::AutoInc(r) => {
            // 使ったあとにオペランドのデータ型ぶん足す。
            let a = r_get(b, *r);
            r_set(b, *r, a.wrapping_add(sz));
            a
        }
        Spec::AutoIncDef(r) => {
            // 間接は常に longword（4）進む。
            let p = r_get(b, *r);
            r_set(b, *r, p.wrapping_add(4));
            load(b, p, 4)? as u32
        }
        Spec::Abs(a) => *a,
        // PC 相対の基底は指定子拡張の直後（=この指定子の終端）。
        Spec::Disp { r, d, .. } => {
            let base = if *r == pc { end } else { r_get(b, *r) };
            base.wrapping_add(*d as u32)
        }
        Spec::DispDef { r, d, .. } => {
            let base = if *r == pc { end } else { r_get(b, *r) };
            load(b, base.wrapping_add(*d as u32), 4)? as u32
        }
        // リテラル・レジスタ・index・即値は基底を生産できない
        // （legality が先に弾くので普通は到達しない）。
        _ => return Err(fault(scb::RESERVED_MODE, None)),
    })
}

/// 指定子を評価して読み書き先を返す。自動増減の更新と間接の
/// 読み出しはここで起きる。`start`/`end` はこの指定子（index なら
/// 全体）の先頭・終端の絶対アドレス。
fn eval_spec(
    b: &mut InterpBackend,
    s: &Spec,
    w: Width,
    start: u32,
    end: u32,
) -> Result<Loc, InterpExit> {
    let sz = w.bytes();
    Ok(match s {
        Spec::Lit(v) => Loc::Val {
            v: fp_lit(w, *v),
            addr: start,
        },
        Spec::Indexed { rx, base } => {
            // 基底指定子の終端は index 指定子全体の終端と同じ位置
            // （PC 相対の基底もそこを基準にする）。
            let a = eval_addr(b, base, sz, start + 1, end)?;
            Loc::Mem(a.wrapping_add(r_get(b, *rx).wrapping_mul(sz)))
        }
        Spec::Reg(r) => Loc::Reg(*r),
        // 即値のオペランドアドレスは拡張バイトの位置そのもの。
        Spec::Imm { v, .. } => Loc::Val {
            v: *v,
            addr: start + 1,
        },
        _ => Loc::Mem(eval_addr(b, s, sz, start, end)?),
    })
}

/// オペランド指定子をアクセス型つきで評価する。アクセスに合わ
/// ない指定子は予約アドレッシングモード fault（SCB 0x1c）。
/// UNPREDICTABLE は受理し、結果は指定子の自然な評価に従う。
// Ref: SPEC-VAX-ARM（アドレッシングモードの章）.
pub fn eval_op(
    b: &mut InterpBackend,
    op: &Opnd,
    ty: OpTy,
    start: u32,
    end: u32,
) -> Result<Loc, InterpExit> {
    let Opnd::Spec(s) = op else {
        return Err(fault(scb::RESERVED_MODE, None));
    };
    if specifier::legality(s, ty.acc) == Legality::Illegal {
        return Err(fault(scb::RESERVED_MODE, None));
    }
    eval_spec(b, s, ty.width, start, end)
}

/// オペランドの読み出し（.r/.m）。幅 `w` のバイト数だけ見る。
pub fn read(b: &mut InterpBackend, loc: &Loc, w: Width) -> Result<u128, InterpExit> {
    match *loc {
        Loc::Reg(r) => Ok(reg_read(b, r, w)),
        Loc::Mem(a) => load(b, a, w.bytes()),
        Loc::Val { v, .. } => Ok(v & mask_w(w)),
    }
}

/// オペランドへの書き込み（.w/.m）。
pub fn write(b: &mut InterpBackend, loc: &Loc, w: Width, v: u128) -> Result<(), InterpExit> {
    match *loc {
        Loc::Reg(r) => {
            reg_write(b, r, w, v);
            Ok(())
        }
        Loc::Mem(a) => store(b, a, w.bytes(), v),
        // 即値への書き込みは建築上 UNPREDICTABLE — 拡張バイトの
        // 位置へのメモリ書き込みとして決定的に振る舞う。
        Loc::Val { addr, .. } => store(b, addr, w.bytes(), v),
    }
}

/// .a/.v オペランドの実効アドレス。Reg は .a では fault
/// （legality が先に弾くので普通は到達しない）。
pub fn loc_addr(loc: &Loc) -> Result<u32, InterpExit> {
    match *loc {
        Loc::Mem(a) | Loc::Val { addr: a, .. } => Ok(a),
        Loc::Reg(_) => Err(fault(scb::RESERVED_MODE, None)),
    }
}

/// 浮動型の語順の並べ替え（自己逆）。VAX は F/D/G/H を 16 ビット
/// 語単位の「3412」順（符号・指数を含む語が最下位アドレス）で
/// 置く。decfp の正準形（`bits()`、符号は最上位ビット）との写像は
/// この指定子層が担う — 整数の mov 系は生の語順を写し、浮動
/// 演算（VX9）がオペランドの入出力にこの写像を掛ける。
// Ref: SPEC-VAX-ARM（浮動小数点形式の章）.
#[must_use]
pub fn fp_order(w: Width, v: u128) -> u128 {
    if !matches!(w, Width::F | Width::D | Width::G | Width::H) {
        return v;
    }
    let n = w.bytes() / 2;
    let mut out = 0u128;
    for i in 0..n {
        out |= ((v >> (16 * i)) & 0xffff) << (16 * (n - 1 - i));
    }
    out
}

/// 短リテラルの値。浮動型の指定子に付く 6 ビットリテラルは
/// 3 ビットの指数部と 3 ビットの仮数部からなる値（符号は常に 0。
/// 指数は形式のバイアス加算、仮数は係数の上位 3 ビット）。
/// 返すのは読み出し側の `fp_order` が正準形へ戻せる形に語順を
/// 掛けた値。整数型は零拡張。
// Ref: SPEC-VAX-ARM（リテラルモードの節）.
pub(super) fn fp_lit(w: Width, v: u8) -> u128 {
    let e3 = u128::from(v >> 3);
    let f3 = u128::from(v & 7);
    let canon = match w {
        Width::F => ((128 + e3) << 23) | (f3 << 20),
        Width::D => ((128 + e3) << 55) | (f3 << 52),
        Width::G => ((1024 + e3) << 52) | (f3 << 49),
        Width::H => ((16384 + e3) << 112) | (f3 << 109),
        _ => return u128::from(v),
    };
    fp_order(w, canon)
}

/// VAX の fault（予約オペランド・予約モード・特権命令等 — 復帰先は
/// 命令先頭）。SCB のオフセットをコードに載せる。
#[must_use]
pub fn fault(code: u32, addr: Option<u64>) -> InterpExit {
    InterpExit::Exception(GuestException {
        kind: ExceptionKind::Undefined,
        code: u64::from(code),
        addr,
        in_delay_slot: false,
    })
}

/// VAX の trap（BPT・算術等 — 復帰先は次の命令）。
#[must_use]
pub fn trap(code: u32) -> InterpExit {
    InterpExit::Exception(GuestException {
        kind: ExceptionKind::Trap,
        code: u64::from(code),
        addr: None,
        in_delay_slot: false,
    })
}

/// `-(SP)` への積み込み（pushl/pusha 系。SP は先に 4 引かれる。
/// 条件コードは変えない）。
pub(super) fn push(b: &mut InterpBackend, v: u128) -> Result<(), InterpExit> {
    let sp = r_get(b, reg::SP as u8).wrapping_sub(4);
    r_set(b, reg::SP as u8, sp);
    store(b, sp, 4, v)
}

/// 分岐変位オペランド（.b）の値。
pub(super) fn br_displ(f: &Fetched, i: usize) -> i32 {
    match f.ops[i] {
        Opnd::Br(d) => d,
        _ => 0,
    }
}

/// 分岐の成立（PC は命令の終端 —— 変位は命令終端基準）。
pub(super) fn branch(b: &mut InterpBackend, displ: i32) {
    let pc = r_get(b, reg::PC as u8);
    r_set(b, reg::PC as u8, pc.wrapping_add(displ as u32));
}

/// オペランド `i` の評価（`insn_ops` の型と `pos` の位置を引く）。
pub(crate) fn eval(
    b: &mut InterpBackend,
    f: &Fetched,
    pos: &[(u32, u32)],
    i: usize,
) -> Result<Loc, InterpExit> {
    let ty = specifier::insn_ops(f.insn)[i];
    eval_op(b, &f.ops[i], ty, pos[i].0, pos[i].1)
}

/// オペランド `i` の評価+読み出し（`eval` と `read` はともに
/// `&mut` を取るので、入れ子呼び出しを避ける畳込み）。
pub(crate) fn eval_r(
    b: &mut InterpBackend,
    f: &Fetched,
    pos: &[(u32, u32)],
    i: usize,
    w: Width,
) -> Result<u128, InterpExit> {
    let l = eval(b, f, pos, i)?;
    read(b, &l, w)
}

/// オペランド `i` の評価+アドレス化（`.a` 系の値）。
pub(crate) fn eval_a(
    b: &mut InterpBackend,
    f: &Fetched,
    pos: &[(u32, u32)],
    i: usize,
) -> Result<u32, InterpExit> {
    let l = eval(b, f, pos, i)?;
    loc_addr(&l)
}
