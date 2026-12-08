// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! SPARC のメモリアクセス・不可分操作・ASI 指定転送である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, Width};

use super::super::Insn;
use super::control::{asi_priv_check, nop, unimp};
use super::fp::{fgetw64, fp_check, fprs_dirty, fputw64, lddf, ldf, stdf, stf};
use super::state::{
    ATOMIC_RW, DATA_READ, DATA_WRITE, Fpr, Gpr, Src2, amask, read, src2, wmask, write,
};

/// 実効アドレス。rs1 + src2 をモデルの語幅で包む。V7/V8 のデータ
/// アクセスも 32 ビットアドレスなので `wmask` をかける。V9 では
/// PSTATE.AM のアドレスマスクも効く。
/// Ref: SPEC-SPARC-V8 (Version 8) §Load/Store Instructions.
pub(super) fn eff_addr<B: Backend>(b: &mut B, rs1: Gpr, s: Src2) -> B::V<W64> {
    let base = read(b, rs1);
    let off = src2(b, s);
    let sum = b.add::<W64>(base, off);
    let a = wmask(b, sum);
    amask(b, a)
}

/// ロードの共通処理。`se` が立っていれば符号拡張する。
/// Ref: SPEC-SPARC-V8 (Version 8) §Load Instructions.
fn ld_common<B: Backend, W: Width>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2, se: bool) -> Flow<B> {
    let addr = eff_addr(b, rs1, s);
    let v: B::V<W> = b.load::<W>(addr, DATA_READ)?;
    let w = if se {
        b.sext::<W, W64>(v)
    } else {
        b.zext::<W, W64>(v)
    };
    let m = wmask(b, w);
    write(b, rd, m);
    Ok(())
}

/// ストアの共通処理。rd の下位をそのまま格納する。
/// Ref: SPEC-SPARC-V8 (Version 8) §Store Instructions.
fn st_common<B: Backend, W: Width>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    let addr = eff_addr(b, rs1, s);
    let v = read(b, rd);
    let lo = b.trunc::<W64, W>(v);
    b.store::<W>(addr, lo, DATA_WRITE)?;
    Ok(())
}

/// LD（word。BE・自然整列）。
pub fn ld<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    ld_common::<B, W32>(b, rd, rs1, s, false)
}

/// LDUB（符号なしバイト）。
pub fn ldub<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    ld_common::<B, W8>(b, rd, rs1, s, false)
}

/// LDSB（符号付きバイト）。
pub fn ldsb<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    ld_common::<B, W8>(b, rd, rs1, s, true)
}

/// LDUH（符号なしハーフワード）。
pub fn lduh<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    ld_common::<B, W16>(b, rd, rs1, s, false)
}

/// LDSH（符号付きハーフワード）。
pub fn ldsh<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    ld_common::<B, W16>(b, rd, rs1, s, true)
}

/// LDD（ダブルワード。rd には上位（アドレス側）、rd2 には下位）。
/// rd は偶数でなければならない。奇数の宛先レジスタ番号を指す
/// LDD/STD は illegal_instruction トラップ。
/// Ref: SPEC-SPARC-V8 (Version 8) §LDD;
///      SPEC-SPARC-V9 §Register-Pair Operands.
pub fn ldd<B: Backend>(b: &mut B, rd: Gpr, rd2: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    if rd.0 & 1 != 0 {
        return Err(unimp(b, 0));
    }
    let addr = eff_addr(b, rs1, s);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let sh32 = b.konst::<W64>(32);
    let hi = b.shr_l::<W64>(v, sh32);
    let mhi = wmask(b, hi);
    write(b, rd, mhi);
    // V9 でも各半分は 32 ビットワードとしてレジスタに入るので、
    // 語幅に関係なく 32 ビットで切って拡張する。
    let lo32 = b.trunc::<W64, W32>(v);
    let e = b.zext::<W32, W64>(lo32);
    let mlo = wmask(b, e);
    write(b, rd2, mlo);
    Ok(())
}

/// ST（word）。
pub fn st<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    st_common::<B, W32>(b, rd, rs1, s)
}

/// STB（バイト）。
pub fn stb<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    st_common::<B, W8>(b, rd, rs1, s)
}

/// STH（ハーフワード）。
pub fn sth<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    st_common::<B, W16>(b, rd, rs1, s)
}

/// STD（ダブルワード。rd が上位（アドレス側）、rd2 が下位）。
/// Ref: SPEC-SPARC-V8 (Version 8) §STD.
pub fn std<B: Backend>(b: &mut B, rd: Gpr, rd2: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    if rd.0 & 1 != 0 {
        return Err(unimp(b, 0));
    }
    let addr = eff_addr(b, rs1, s);
    let hi = read(b, rd);
    let hi32 = wmask(b, hi);
    let sh32 = b.konst::<W64>(32);
    let h = b.shl::<W64>(hi32, sh32);
    // V9 でも各半分は 32 ビットワードなので、rd2 の上位は捨てる。
    let lo = read(b, rd2);
    let lo32 = b.trunc::<W64, W32>(lo);
    let l = b.zext::<W32, W64>(lo32);
    let v = b.or::<W64>(h, l);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// LDSTUB。バイトを読み 0xFF を書き戻す不可分操作。
/// Ref: SPEC-SPARC-V8 (Version 8) §LDSTUB.
pub fn ldstub<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    let addr = eff_addr(b, rs1, s);
    b.probe(addr, 1, ATOMIC_RW)?;
    let v: B::V<W8> = b.load::<W8>(addr, ATOMIC_RW)?;
    let ff = b.konst::<W8>(0xff);
    b.store::<W8>(addr, ff, ATOMIC_RW)?;
    let w = b.zext::<W8, W64>(v);
    let m = wmask(b, w);
    write(b, rd, m);
    Ok(())
}

/// SWAP。メモリのワードと rd の下位 32 ビットを交換する不可分操作。
/// Ref: SPEC-SPARC-V8 (Version 8) §SWAP.
pub fn swap<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    let addr = eff_addr(b, rs1, s);
    b.probe(addr, 4, ATOMIC_RW)?;
    let v: B::V<W32> = b.load::<W32>(addr, ATOMIC_RW)?;
    let rv = read(b, rd);
    let rv32 = b.trunc::<W64, W32>(rv);
    b.store::<W32>(addr, rv32, ATOMIC_RW)?;
    let w = b.zext::<W32, W64>(v);
    let m = wmask(b, w);
    write(b, rd, m);
    Ok(())
}

/// LDSW（V9。符号付きワード → 64 ビット符号拡張）。
/// Ref: SPEC-SPARC-V9 §LDSW.
pub fn ldsw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    ld_common::<B, W32>(b, rd, rs1, s, true)
}

/// LDX（V9。ダブルワード、全 64 ビット）。
/// Ref: SPEC-SPARC-V9 §LDX.
pub fn ldx<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    let addr = eff_addr(b, rs1, s);
    let v: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    write(b, rd, v);
    Ok(())
}

/// STX（V9。ダブルワード、全 64 ビット）。
/// Ref: SPEC-SPARC-V9 §STX.
pub fn stx<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, s: Src2) -> Flow<B> {
    let addr = eff_addr(b, rs1, s);
    let v = read(b, rd);
    b.store::<W64>(addr, v, DATA_WRITE)?;
    Ok(())
}

/// CASA/CASXA の共通処理。rd が比較値、rs2 が新値。メモリの値が
/// rd と等しければ rs2 を書き込み、rd には常に旧値が戻る。
/// ASI 指定形と %asi 形とも、本モデルのアドレス空間は一つしか
/// ないので通常空間へのアクセスに畳み込む（%asi レジスタは
/// ユーザーモードから書けず既定値に留まるため）。
/// Ref: SPEC-SPARC-V9 §CASA, §CASXA.
pub(super) fn cas_common<B: Backend>(
    b: &mut B,
    rd: Gpr,
    rs1: Gpr,
    rs2: Gpr,
    wide: bool,
) -> Flow<B> {
    let base = read(b, rs1);
    let a = wmask(b, base);
    let addr = amask(b, a);
    // CAS の比較値は rs2、格納する新値は rd。rd にはメモリの
    // 旧値を返す。Ref: SPEC-SPARC-V9 §CASA/CASXA.
    let cmp = read(b, rs2);
    let newv = read(b, rd);
    if wide {
        b.probe(addr, 8, ATOMIC_RW)?;
        let old: B::V<W64> = b.load::<W64>(addr, ATOMIC_RW)?;
        let eq = b.cmp::<W64>(Cmp::Eq, old, cmp);
        b.if_then(eq, |bb| bb.store::<W64>(addr, newv, ATOMIC_RW))?;
        write(b, rd, old);
    } else {
        b.probe(addr, 4, ATOMIC_RW)?;
        let old: B::V<W32> = b.load::<W32>(addr, ATOMIC_RW)?;
        let c32 = b.trunc::<W64, W32>(cmp);
        let eq = b.cmp::<W32>(Cmp::Eq, old, c32);
        let n32 = b.trunc::<W64, W32>(newv);
        b.if_then(eq, |bb| bb.store::<W32>(addr, n32, ATOMIC_RW))?;
        let e = b.zext::<W32, W64>(old);
        let m = wmask(b, e);
        write(b, rd, m);
    }
    Ok(())
}

/// ASI 指定形の共通処理。権限判定のあと、対応する通常形と同じ
/// 意味論を走らせる。アドレス空間の区別は後続ステップで扱う。
pub(super) fn asi_access<B: Backend>(
    b: &mut B,
    insn: Insn,
    rd: Gpr,
    rs1: Gpr,
    s: Src2,
    asi: B::V<W64>,
) -> Flow<B> {
    asi_priv_check(b, asi)?;
    let rd2 = Gpr(rd.0.wrapping_add(1) & 31);
    match insn {
        Insn::Lda | Insn::LdaI => ld(b, rd, rs1, s),
        Insn::Lduba | Insn::LdubaI => ldub(b, rd, rs1, s),
        Insn::Lduha | Insn::LduhaI => lduh(b, rd, rs1, s),
        Insn::Ldda | Insn::LddaI => ldd(b, rd, rd2, rs1, s),
        Insn::Ldsba | Insn::LdsbaI => ldsb(b, rd, rs1, s),
        Insn::Ldsha | Insn::LdshaI => ldsh(b, rd, rs1, s),
        Insn::Ldstuba | Insn::LdstubaI => ldstub(b, rd, rs1, s),
        Insn::Ldswa | Insn::LdswaI => ldsw(b, rd, rs1, s),
        Insn::Ldxa | Insn::LdxaI => ldx(b, rd, rs1, s),
        Insn::Stxa | Insn::StxaI => stx(b, rd, rs1, s),
        Insn::Sta | Insn::StaI => st(b, rd, rs1, s),
        Insn::Stba | Insn::StbaI => stb(b, rd, rs1, s),
        Insn::Stha | Insn::SthaI => sth(b, rd, rs1, s),
        Insn::Stda | Insn::StdaI => std(b, rd, rd2, rs1, s),
        Insn::Swapa | Insn::SwapaI => swap(b, rd, rs1, s),
        Insn::Prefetch | Insn::PrefetchI => nop(b),
        _ => unreachable!(),
    }
}

/// 64 ビット値のバイト反転。
fn bswap64<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let mut out = b.konst::<W64>(0);
    let m = b.konst::<W64>(0xff);
    for i in 0..8u64 {
        let sh = b.konst::<W64>(i * 8);
        let byte = b.shr_l::<W64>(v, sh);
        let byte = b.and::<W64>(byte, m);
        let shl = b.konst::<W64>((7 - i) * 8);
        let w = b.shl::<W64>(byte, shl);
        out = b.or::<W64>(out, w);
    }
    out
}

/// BLK 系 ASI かどうかの判定。対象は UltraSPARC 系のブロック
/// 転送 ASI の集合 {0x16,0x17,0x1e,0x1f,0x70,0x71,0x78,0x79,
/// 0xe0,0xe2,0xf0,0xf1,0xf8,0xf9} に絞る。これらの ASI 割当は
/// V9 では実装依存領域（ASI 表の impl. dep. 行）で、ブロック転送の
/// 意味は一次資料に根拠のない設計判断。
// 実装依存 ASI の意味は一次資料に根拠なし。
/// Ref: SPEC-SPARC-V9 §Address Space Identifiers (ASI 表).
fn is_blk_asi<B: Backend>(b: &mut B, asi: B::V<W64>) -> B::B {
    let one = b.konst::<W64>(1);
    let z = b.konst::<W64>(0);
    // (asi & 0xf6) == {0x70,0xf0,0x16} で BLK/リトル形/4V 形を
    // 拾う。bit0・bit3 を落とした共通部分。
    let m = b.konst::<W64>(0xf6);
    let m = b.and::<W64>(asi, m);
    let mut acc = z;
    for k in [0x70u64, 0xf0, 0x16] {
        let k = b.konst::<W64>(k);
        let c = b.cmp::<W64>(Cmp::Eq, m, k);
        let v = b.select::<W64>(c, one, z);
        acc = b.or::<W64>(acc, v);
    }
    // BLK_COMMIT は {0xe0,0xe2}。bit1 だけを落とす。
    let m2 = b.konst::<W64>(0xfd);
    let m2 = b.and::<W64>(asi, m2);
    let ke0 = b.konst::<W64>(0xe0);
    let c = b.cmp::<W64>(Cmp::Eq, m2, ke0);
    let v = b.select::<W64>(c, one, z);
    let acc = b.or::<W64>(acc, v);
    b.cmp::<W64>(Cmp::Ne, acc, z)
}

/// LDDFA/STDFA の BLK 系 ASI 転送（64 バイト）。fd 桁は V9 の
/// d 形レジスタ番号規則（命令桁 bit0 が番号の bit5）で
/// R = (fd&0x1e)|((fd&1)<<5) に写す。転送は連続する 8 個の
/// 倍精度スロット f[R/2 .. R/2+7] なので、R は 8 の倍数かつ
/// R ≤ 48（%d48 まで。%d56 から始めると 8 個目が %d70 となり
/// 範囲を超える）でなければならない。リトル ASI（asi の bit3）は
/// 各ダブルワードをバイト反転する。64 バイト転送の意味は実装依存
/// ASI の利用で、一次資料に根拠のない設計判断。
/// Ref: SPEC-SPARC-V9 §Floating-Point Register Number Encoding,
///      §Address Space Identifiers (ASI 表).
fn fasi_blk<B: Backend>(
    b: &mut B,
    insn: Insn,
    fd: u8,
    rs1: Gpr,
    s: Src2,
    asi: B::V<W64>,
) -> Flow<B> {
    let r = if b.param::<super::super::Word64Param>() {
        (fd & 0x1e) | ((fd & 1) << 5)
    } else {
        fd & 0x1e
    };
    if r & 7 != 0 || r > 48 {
        return Err(unimp(b, 0));
    }
    let d0 = r >> 1;
    let addr = eff_addr(b, rs1, s);
    // ブロック転送は 64 バイト整列が要る（実装依存 ASI の意味で
    // 一次資料に根拠のない設計判断）。メモリ層の自然整列検査では
    // 8 バイトまでしか見ないので、ここで 64 バイト境界を確かめる。
    let m = b.konst::<W64>(0x3f);
    let mis = b.and::<W64>(addr, m);
    let z0 = b.konst::<W64>(0);
    let bad = b.cmp::<W64>(Cmp::Ne, mis, z0);
    b.if_then(bad, |bb| {
        Err(bb.raise(polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::Align,
            code: 0,
            addr: None,
            in_delay_slot: false,
        }))
    })?;
    let eight = b.konst::<W64>(8);
    let lit = b.and::<W64>(asi, eight);
    let z = b.konst::<W64>(0);
    let little = b.cmp::<W64>(Cmp::Ne, lit, z);
    match insn {
        Insn::Lddfa | Insn::LddfaI => {
            for i in 0..8u8 {
                let off = b.konst::<W64>(u64::from(i) * 8);
                let a = b.add::<W64>(addr, off);
                let v: B::V<W64> = b.load::<W64>(a, DATA_READ)?;
                let sw = bswap64(b, v);
                let v = b.select::<W64>(little, sw, v);
                b.set(Fpr(d0 + i).state(), v);
            }
            fprs_dirty(b, d0, d0 + 7);
            Ok(())
        }
        Insn::Stdfa | Insn::StdfaI => {
            for i in 0..8u8 {
                let v: B::V<W64> = b.get(Fpr(d0 + i).state());
                let sw = bswap64(b, v);
                let v = b.select::<W64>(little, sw, v);
                let off = b.konst::<W64>(u64::from(i) * 8);
                let a = b.add::<W64>(addr, off);
                b.store::<W64>(a, v, DATA_WRITE)?;
            }
            Ok(())
        }
        _ => unreachable!(),
    }
}

/// FL8 系 SHORT ASI 転送。LDDFA/STDFA 限定で f[fd] の最下位
/// 1 バイトだけを転送する。1 バイトなのでリトル形でも同じ。
/// FL8 系 ASI は V9 の実装依存 ASI 領域で、部分転送の意味は
/// 一次資料に根拠のない設計判断。
/// Ref: SPEC-SPARC-V9 §Address Space Identifiers (ASI 表).
fn fasi_short8<B: Backend>(b: &mut B, insn: Insn, fd: u8, rs1: Gpr, s: Src2) -> Flow<B> {
    let addr = eff_addr(b, rs1, s);
    match insn {
        Insn::Lddfa | Insn::LddfaI => {
            let v: B::V<W8> = b.load::<W8>(addr, DATA_READ)?;
            let v64 = b.zext::<W8, W64>(v);
            fputw64(b, fd, v64)
        }
        Insn::Stdfa | Insn::StdfaI => {
            let v64 = fgetw64(b, fd)?;
            let v = b.trunc::<W64, W8>(v64);
            b.store::<W8>(addr, v, DATA_WRITE)
        }
        _ => unreachable!(),
    }
}

/// FL16 系 SHORT ASI 転送。LDDFA/STDFA 限定で f[fd] の最下位
/// 2 バイトだけを転送する。リトル ASI ではハーフワードを
/// バイト反転する。FL16 系 ASI は V9 の実装依存 ASI 領域で、
/// 部分転送の意味は一次資料に根拠のない設計判断。
/// Ref: SPEC-SPARC-V9 §Address Space Identifiers (ASI 表).
fn fasi_short16<B: Backend>(
    b: &mut B,
    insn: Insn,
    fd: u8,
    rs1: Gpr,
    s: Src2,
    asi: B::V<W64>,
) -> Flow<B> {
    let addr = eff_addr(b, rs1, s);
    let eight = b.konst::<W64>(8);
    let lit = b.and::<W64>(asi, eight);
    let z = b.konst::<W64>(0);
    let little = b.cmp::<W64>(Cmp::Ne, lit, z);
    let bswap = |b: &mut B, v: B::V<W16>| {
        let k = b.konst::<W16>(8);
        let lo = b.shl::<W16>(v, k);
        let hi = b.shr_l::<W16>(v, k);
        b.or::<W16>(hi, lo)
    };
    match insn {
        Insn::Lddfa | Insn::LddfaI => {
            let v: B::V<W16> = b.load::<W16>(addr, DATA_READ)?;
            let sw = bswap(b, v);
            let v = b.select::<W16>(little, sw, v);
            let v64 = b.zext::<W16, W64>(v);
            fputw64(b, fd, v64)
        }
        Insn::Stdfa | Insn::StdfaI => {
            let v64 = fgetw64(b, fd)?;
            let v = b.trunc::<W64, W16>(v64);
            let sw = bswap(b, v);
            let v = b.select::<W16>(little, sw, v);
            b.store::<W16>(addr, v, DATA_WRITE)
        }
        _ => unreachable!(),
    }
}

/// FPU の ASI 指定アクセス。BLK 系 ASI では 64 バイト転送、
/// FL8/FL16 系では 1/2 バイト転送、それ以外は
/// ldf/lddf/stf/stdf/ldqf/stqf と同じ。BLK/FL 系 ASI への分岐は
/// V9 の実装依存 ASI 領域の利用で設計判断。
/// Ref: SPEC-SPARC-V9 §Load Floating-Point from Alternate Space,
///      §Store Floating-Point into Alternate Space,
///      §Address Space Identifiers (ASI 表).
pub(super) fn fasi_access<B: Backend>(
    b: &mut B,
    insn: Insn,
    fd: u8,
    rs1: Gpr,
    s: Src2,
    asi: B::V<W64>,
) -> Flow<B> {
    asi_priv_check(b, asi)?;
    fp_check(b)?;
    // SHORT ASI。bit0=S、bit3=L を落として
    // (asi & 0xf4) == 0xd0 で FL8（0xd0-0xd1,0xd8-0xd9）と
    // FL16（0xd2-0xd3,0xda-0xdb）の両方を拾う。
    let m = b.konst::<W64>(0xf4);
    let m = b.and::<W64>(asi, m);
    let k = b.konst::<W64>(0xd0);
    let is_short = b.cmp::<W64>(Cmp::Eq, m, k);
    // FL16 だけ bit1 が立つ。
    let m2 = b.konst::<W64>(2);
    let m2 = b.and::<W64>(asi, m2);
    let z = b.konst::<W64>(0);
    let is16 = b.cmp::<W64>(Cmp::Ne, m2, z);
    if !matches!(
        insn,
        Insn::Lddfa | Insn::LddfaI | Insn::Stdfa | Insn::StdfaI
    ) {
        // BLK/SHORT ASI は lddfa/stdfa だけが使う。それ以外の
        // FP-ASI 命令で指定すると illegal instruction とする
        // （実装依存 ASI の扱いで、一次資料に根拠のない設計判断）。
        let blk = is_blk_asi(b, asi);
        return b.if_then_else(
            blk,
            |bb| Err(unimp(bb, 0)),
            |bb| {
                bb.if_then_else(
                    is_short,
                    |bbb| Err(unimp(bbb, 0)),
                    |bbb| match insn {
                        Insn::Ldfa | Insn::LdfaI => ldf(bbb, fd, rs1, s),
                        Insn::Stfa | Insn::StfaI => stf(bbb, fd, rs1, s),
                        Insn::Ldqfa | Insn::LdqfaI => ldqf(bbb, fd, rs1, s),
                        Insn::Stqfa | Insn::StqfaI => stqf(bbb, fd, rs1, s),
                        _ => unreachable!(),
                    },
                )
            },
        );
    }
    let is_blk = is_blk_asi(b, asi);
    b.if_then_else(
        is_blk,
        |bb| fasi_blk(bb, insn, fd, rs1, s, asi),
        |bb| {
            bb.if_then_else(
                is_short,
                |bbb| {
                    bbb.if_then_else(
                        is16,
                        |c| fasi_short16(c, insn, fd, rs1, s, asi),
                        |c| fasi_short8(c, insn, fd, rs1, s),
                    )
                },
                |bbb| {
                    if matches!(insn, Insn::Lddfa | Insn::LddfaI) {
                        lddf(bbb, fd, rs1, s)
                    } else {
                        stdf(bbb, fd, rs1, s)
                    }
                },
            )
        },
    )
}

/// LDQFA。16 バイト。q 番号（6 ビット番号）は 4 の倍数で
/// なければならない。連続する 2 スロットへ書く。4 の倍数でない
/// 場合は本則では fp_exception_other（FSR.ftt=invalid_fp_register）
/// だが、本モデルは FSR.ftt を持たないので illegal instruction に
/// 畳む（設計判断）。
/// Ref: SPEC-SPARC-V9 §Load Floating-Point from Alternate Space,
///      §Floating-Point Register Number Encoding.
fn ldqf<B: Backend>(b: &mut B, fd: u8, rs1: Gpr, s: Src2) -> Flow<B> {
    // fd の bit1（R の bit1）が立つと 4 の倍数にならない。
    if fd & 2 != 0 {
        return Err(unimp(b, 0));
    }
    let rq = if b.param::<super::super::Word64Param>() {
        (fd & 0x1c) | ((fd & 1) << 5)
    } else {
        fd & 0x1c
    };
    let q0 = rq >> 1;
    let addr = eff_addr(b, rs1, s);
    let hi: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    b.set(Fpr(q0).state(), hi);
    let eight = b.konst::<W64>(8);
    let a2 = b.add::<W64>(addr, eight);
    let lo: B::V<W64> = b.load::<W64>(a2, DATA_READ)?;
    b.set(Fpr(q0 + 1).state(), lo);
    fprs_dirty(b, q0, q0 + 1);
    Ok(())
}

/// STQFA。16 バイト。q 番号の制約と非整列時の扱いは LDQFA と
/// 同じ（illegal instruction に畳む設計判断）。
/// Ref: SPEC-SPARC-V9 §Store Floating-Point into Alternate Space.
fn stqf<B: Backend>(b: &mut B, fd: u8, rs1: Gpr, s: Src2) -> Flow<B> {
    if fd & 2 != 0 {
        return Err(unimp(b, 0));
    }
    let rq = if b.param::<super::super::Word64Param>() {
        (fd & 0x1c) | ((fd & 1) << 5)
    } else {
        fd & 0x1c
    };
    let q0 = rq >> 1;
    let addr = eff_addr(b, rs1, s);
    let hi: B::V<W64> = b.get(Fpr(q0).state());
    b.store::<W64>(addr, hi, DATA_WRITE)?;
    let eight = b.konst::<W64>(8);
    let a2 = b.add::<W64>(addr, eight);
    let lo: B::V<W64> = b.get(Fpr(q0 + 1).state());
    b.store::<W64>(a2, lo, DATA_WRITE)
}
