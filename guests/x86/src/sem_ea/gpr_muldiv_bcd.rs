// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 汎用レジスタの乗除算（`imul`・`mul`・`div`・`idiv`）と BCD 調整命令（`daa`・`das`・`aaa`・`aam` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, W128, Width};

use super::gpr_alu::{band, bnot, bor, put_ndd, rd_w};
use super::stack_flow::int_real;
use crate::MapDec;
use crate::decode::{self, Hw, Rm};
use crate::sem::{
    self, FLAG_CF, FLAG_OF, Gpr, eflags_ref, pf_bit, pick, read_cf, szp_bits, update_add_flags,
    update_logic_flags, update_sub_flags,
};

/// CF/OF を同じ値に更新し、他のフラグは保存する（IMUL: SZPA は未定義）。
fn set_cf_of<B: Backend>(b: &mut B, ovf: B::B) {
    let old: B::V<W32> = b.get(eflags_ref());
    let m = sem::FLAG_CF | sem::FLAG_OF;
    let nm = b.konst::<W32>(!m);
    let cleared = b.and::<W32>(old, nm);
    let mv = b.konst::<W32>(m);
    let z0 = b.konst::<W32>(0);
    let on = b.select::<W32>(ovf, mv, z0);
    let efl = b.or::<W32>(cleared, on);
    b.set(eflags_ref(), efl);
}

fn imul3_w<B: Backend, W: Hw>(
    b: &mut B,
    g: Gpr,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
    imm: i64,
) -> Flow<B> {
    let x = rd_w::<B, W>(b, ea, d)?;
    let y = b.konst::<W>(W::from_u128(imm as u64 as u128));
    let lo = b.mul::<W>(x, y);
    let hi = b.mulh::<W>(x, y);
    let sh = b.konst::<W>(W::from_u128(u128::from(W::BITS - 1)));
    let expect = b.shr_a::<W>(lo, sh);
    let ovf = b.cmp::<W>(Cmp::Ne, hi, expect);
    // map4 の即値形は NDD ではなく ZU。宛先は reg のまま、
    // ND=1 で上位をゼロにする（16 ビット幅でだけ意味を持つ）。
    if d.ndd {
        put_ndd::<B, W>(b, g, lo);
    } else {
        W::put(b, g, d, lo);
    }
    if d.nf {
        return Ok(());
    }
    if b.param::<crate::ImulFlagsParam>() == crate::IMUL_FLAGS_SZP {
        // 80286 の実測フラグ（SST 80286）：SF は積の符号（上位語の
        // 符号ビット）、ZF は上位語 == 0、PF は `hi ^ sext(lo)` の
        // 下位バイトの偶数性、CF/OF は溢れ。AF は未定義で残す。
        let z = b.konst::<W>(W::from_u128(0));
        let sf = b.cmp::<W>(Cmp::LtS, hi, z);
        let zf = b.cmp::<W>(Cmp::Eq, hi, z);
        let xw = b.xor::<W>(hi, expect);
        let old: B::V<W32> = b.get(eflags_ref());
        let keep = b.konst::<W32>(
            !(sem::FLAG_CF | sem::FLAG_ZF | sem::FLAG_SF | sem::FLAG_PF | sem::FLAG_OF),
        );
        let cf = pick(b, ovf, sem::FLAG_CF);
        let zfb = pick(b, zf, sem::FLAG_ZF);
        let sfb = pick(b, sf, sem::FLAG_SF);
        let pfb = pf_bit(b, xw);
        let ofb = pick(b, ovf, sem::FLAG_OF);
        let mut nf = b.and::<W32>(old, keep);
        nf = b.or::<W32>(nf, cf);
        nf = b.or::<W32>(nf, zfb);
        nf = b.or::<W32>(nf, sfb);
        nf = b.or::<W32>(nf, pfb);
        nf = b.or::<W32>(nf, ofb);
        b.set(eflags_ref(), nf);
    } else {
        set_cf_of(b, ovf);
    }
    Ok(())
}

fn imul2_w<B: Backend, W: Hw>(b: &mut B, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    let x = W::get(b, g, d);
    let y = rd_w::<B, W>(b, ea, d)?;
    let lo = b.mul::<W>(x, y);
    let hi = b.mulh::<W>(x, y);
    let sh = b.konst::<W>(W::from_u128(u128::from(W::BITS - 1)));
    let expect = b.shr_a::<W>(lo, sh);
    let ovf = b.cmp::<W>(Cmp::Ne, hi, expect);
    if d.ndd {
        put_ndd::<B, W>(b, Gpr(d.vex_v), lo);
    } else {
        W::put(b, g, d, lo);
    }
    if !d.nf {
        set_cf_of(b, ovf);
    }
    Ok(())
}

/// IMUL Gv, Ev（2 被演算子形）。
pub fn imul2<B: Backend>(b: &mut B, w: u8, g: Gpr, ea: &Rm<B::V<W64>>, d: &MapDec) -> Flow<B> {
    match w {
        16 => imul2_w::<B, W16>(b, g, ea, d),
        64 => imul2_w::<B, W64>(b, g, ea, d),
        _ => imul2_w::<B, W32>(b, g, ea, d),
    }
}

/// IMUL Gv, Ev, Iz/Ib（3 被演算子形）。CF/OF=積が幅に収まらないとき 1。
pub fn imul3<B: Backend>(
    b: &mut B,
    w: u8,
    g: Gpr,
    ea: &Rm<B::V<W64>>,
    d: &MapDec,
    imm: i64,
) -> Flow<B> {
    match w {
        16 => imul3_w::<B, W16>(b, g, ea, d, imm),
        64 => imul3_w::<B, W64>(b, g, ea, d, imm),
        _ => imul3_w::<B, W32>(b, g, ea, d, imm),
    }
}

/// MUL/IMUL r/m（1被演算子形）。積は DX:AX 系に倍幅で入る。
/// CF/OF は上位半分が意味を持つとき 1。フラグのソースは MUL が上位半分
/// そのもの、IMUL が `hi - sext(lo)`（収まり検査の減算）になる（8088 実測）。
pub fn mulx<B: Backend>(b: &mut B, w: u8, d: &MapDec, ea: &Rm<B::V<W64>>, signed: bool) -> Flow<B> {
    match w {
        8 => mulx8(b, d, ea, signed),
        16 => mulx_w::<B, W16, W32>(b, d, ea, signed),
        64 => mulx_w::<B, W64, W128>(b, d, ea, signed),
        _ => mulx_w::<B, W32, W64>(b, d, ea, signed),
    }
}

/// MUL/IMUL のフラグ更新。MUL は `src=hi`・AF=0。IMUL は `src = hi - sext(lo)`
/// で、SZP を `src` から、CF=OF=`src != 0`、AF は `lo` が負かつ `hi` の
/// 下位ニブルが 0xF のとき 1（sext の否定を 2 の補数で加えたときの
/// ニブルキャリーに相当。8088 実測）。
fn mul_flags<B: Backend, W: Hw>(b: &mut B, hi: B::V<W>, lo: B::V<W>, signed: bool) {
    let zro = b.konst::<W>(W::from_u128(0));
    let old: B::V<W32> = b.get(eflags_ref());
    let mask = b.konst::<W32>(!sem::FLAG_OSZPCA);
    let cleared = b.and::<W32>(old, mask);
    let (src, af) = if signed {
        let msb = b.konst::<W>(W::from_u128(1u128 << (W::BITS - 1)));
        let loand = b.and::<W>(lo, msb);
        let negl = b.cmp::<W>(Cmp::Ne, loand, zro);
        let all = b.konst::<W>(W::from_u128((1u128 << W::BITS) - 1));
        let se = b.select::<W>(negl, all, zro);
        let chk = b.sub::<W>(hi, se);
        let hf = b.konst::<W>(W::from_u128(0xF));
        let hiand = b.and::<W>(hi, hf);
        let hif = b.cmp::<W>(Cmp::Eq, hiand, hf);
        let an = pick(b, negl, sem::FLAG_AF);
        let ah = pick(b, hif, sem::FLAG_AF);
        let af = b.and::<W32>(an, ah);
        (chk, af)
    } else {
        (hi, b.konst::<W32>(0))
    };
    let cof = b.cmp::<W>(Cmp::Ne, src, zro);
    let cf = pick(b, cof, sem::FLAG_CF);
    let of = pick(b, cof, sem::FLAG_OF);
    let szp = szp_bits(b, src);
    let mut efl = b.or::<W32>(cleared, cf);
    efl = b.or::<W32>(efl, of);
    efl = b.or::<W32>(efl, szp);
    efl = b.or::<W32>(efl, af);
    b.set(eflags_ref(), efl);
}

/// MUL r/m8 → AX。IMUL では符号拡張してから掛ける。
fn mulx8<B: Backend>(b: &mut B, d: &MapDec, ea: &Rm<B::V<W64>>, signed: bool) -> Flow<B> {
    let al = sem::read8(b, Gpr(0), false);
    let y = rd_w::<B, W8>(b, ea, d)?;
    let (xw, yw) = if signed {
        (b.sext::<W8, W16>(al), b.sext::<W8, W16>(y))
    } else {
        (b.zext::<W8, W16>(al), b.zext::<W8, W16>(y))
    };
    let p = b.mul::<W16>(xw, yw);
    decode::gwr16(b, Gpr(0), p);
    let eight = b.konst::<W16>(8);
    let hi = b.shr_l::<W16>(p, eight);
    let hi8: B::V<W8> = b.trunc::<W16, W8>(hi);
    let lo8: B::V<W8> = b.trunc::<W16, W8>(p);
    mul_flags::<B, W8>(b, hi8, lo8, signed);
    Ok(())
}

fn mulx_w<B: Backend, W: Hw, W2: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    signed: bool,
) -> Flow<B> {
    let x = W::get(b, Gpr(0), d);
    let y = rd_w::<B, W>(b, ea, d)?;
    let (xw, yw) = if signed {
        (b.sext::<W, W2>(x), b.sext::<W, W2>(y))
    } else {
        (b.zext::<W, W2>(x), b.zext::<W, W2>(y))
    };
    let p = b.mul::<W2>(xw, yw);
    let lo: B::V<W> = b.trunc::<W2, W>(p);
    let sh = b.konst::<W2>(W2::from_u128(u128::from(W::BITS)));
    let hiw = b.shr_l::<W2>(p, sh);
    let hi: B::V<W> = b.trunc::<W2, W>(hiw);
    W::put(b, Gpr(0), d, lo);
    W::put(b, Gpr(2), d, hi);
    mul_flags::<B, W>(b, hi, lo, signed);
    Ok(())
}

/// DIV/IDIV r/m。実モードでは 0 除算・商あふれを IVT 0 番へ送る
/// （積まれる IP は命令の次を指す）。それ以外のモードでは DivZero
/// 例外で退出する。8088 がフォールト時に残すフラグは
/// CORD 先頭の `tmpA - tmpB` 比較減算のもの。
#[allow(clippy::too_many_arguments)]
pub fn divx<B: Backend>(
    b: &mut B,
    w: u8,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    eip: u32,
    len: u32,
    sa: u8,
    sseg: u64,
    mode: u8,
    signed: bool,
) -> Flow<B> {
    match w {
        8 => divx8(b, d, ea, eip, len, sa, sseg, mode, signed),
        16 => divx_w::<B, W16, W32>(b, d, ea, eip, len, sa, sseg, mode, signed),
        64 => divx_w::<B, W64, W128>(b, d, ea, eip, len, sa, sseg, mode, signed),
        _ => divx_w::<B, W32, W64>(b, d, ea, eip, len, sa, sseg, mode, signed),
    }
}

/// #DE。実モードでは実機の割り込み 0（FLAGS/CS/次の IP を積んで
/// IVT[0] へ far 分岐）。他モードは divide error 例外。
/// `hi`/`dv` はオペランド幅の（符号付きなら絶対値化後の）被除数
/// 上位半分と除数。8088 では CORD 先頭の `hi - dv` 比較減算の
/// フラグがフォールト時に残る（SST 8088 実測）。
#[allow(clippy::too_many_arguments)]
fn div_fault<B: Backend, W: Width>(
    b: &mut B,
    hi: B::V<W>,
    dv: B::V<W>,
    eip: u32,
    len: u32,
    sa: u8,
    sseg: u64,
    mode: u8,
) -> Flow<B> {
    if mode == 16 {
        let r = b.sub::<W>(hi, dv);
        update_sub_flags::<B, W>(b, hi, dv, r);
        // 8086/8088 は次命令、286 以降はフォールトした命令の先頭を積む
        // （`div_fault_ip` パラメータで選択）。
        let flen = if b.param::<crate::DivFaultIpParam>() == crate::DIV_FAULT_IP_AT_INSN {
            0
        } else {
            len
        };
        int_real(b, eip, flen, 0, sa, sseg)
    } else {
        Err(sem::div0(b, eip))
    }
}

/// mode==16（8088）の DIV/IDIV。CORD 除算マイクロコードを再現する。
///
/// フラグはループ内で最後に実行された F 比較（シフト後 tmpA - 除数）
/// が残す。ただし CF は除算完了時に捨てられる RCL tmpC が ¬商 の
/// 最上位を残すため ¬q_msb に置き換わる。IDIV 成功時は POSTIDIV の
/// CCOF で CF/OF=0。フォールトは 2 種: 入口比較の |hi| ≥ |d|
/// （ゼロ除算を含む）と IDIV 専用の POSTIDIV 商オーバーフロー
/// （商マグニチュードの msb=1。表現可能な -2^(W-1) もフォールト
/// するのが実機動作）。いずれもフラグ更新のあと INT 0 を起こし、
/// 商・剰余は書かない。
#[allow(clippy::too_many_arguments)]
fn div_cord<B: Backend, W: Hw, W2: Width, F: Fn(&mut B, B::V<W>, B::V<W>)>(
    b: &mut B,
    hi: B::V<W>,
    lo: B::V<W>,
    d: B::V<W>,
    dvd: B::V<W2>,
    neg_q: B::B,
    neg_r: B::B,
    signed: bool,
    eip: u32,
    len: u32,
    sa: u8,
    sseg: u64,
    wr: F,
) -> Flow<B> {
    let zero = b.konst::<W>(W::from_u128(0));
    let one = b.konst::<W>(W::from_u128(1));
    let top = b.konst::<W>(W::from_u128(1u128 << (W::BITS - 1)));
    // 入口フォールト: |hi| ≥ |d|。d=0 もここで捕捉される。
    let ef = b.cmp::<W>(Cmp::GeU, hi, d);
    // 商・剰余はマグニチュード除算。ゼロ除算は結果を使わないので 1 に退避。
    let dz = b.cmp::<W>(Cmp::Eq, d, zero);
    let d_safe = b.select::<W>(dz, one, d);
    let d_ext = b.zext::<W, W2>(d_safe);
    let q2 = b.udiv::<W2>(dvd, d_ext);
    let r2 = b.urem::<W2>(dvd, d_ext);
    let q = b.trunc::<W2, W>(q2);
    let r = b.trunc::<W2, W>(r2);
    let qb = b.and::<W>(q, top);
    let q_msb = b.cmp::<W>(Cmp::Ne, qb, zero);
    // POSTIDIV 商オーバーフロー（IDIV のみ）。80286 以降は符号付きの
    // -2^(W-1) を許容するので、q==top かつ商が負になるケースでは
    // q_msb をフォールトに数えない（SST 80286/80386 実測）。
    let q_ovf = if signed && b.param::<crate::Idiv8Param>() == crate::IDIV8_I286 {
        let is_top = b.cmp::<W>(Cmp::Eq, q, top);
        let allow = band(b, is_top, neg_q);
        let nallow = bnot(b, allow);
        band(b, q_msb, nallow)
    } else {
        q_msb
    };
    let mut fault = ef;
    if signed {
        fault = bor(b, ef, q_ovf);
    }
    // 80386: 商が -2^(W-1) を下回る IDIV でも、|被除数| - 2^(2W-2) が
    // [2^(W-1)·|除数|, (2^(W-1)+1)·|除数|) に収まるときは例外にならず、
    // 商を -2^(W-1) に飽和させ剰余は |被除数| - 2^(W-1)|除数| を残す
    // （SST 80386 実測）。80286 では同条件でも #DE になり、8086/80186
    // では商マグニチュード自体が #DE なので、idiv8=i286 かつ
    // fault_atomic=atomic のモデル（= i386 系）に限る。
    let mut q_w = q;
    let mut r_w = r;
    if signed
        && b.param::<crate::Idiv8Param>() == crate::IDIV8_I286
        && b.param::<crate::FaultAtomicParam>() == crate::FAULT_ATOMIC_ATOMIC
    {
        let s = W2::from_u128(1u128 << (W::BITS - 1));
        let s2 = b.konst::<W2>(W2::from_u128(1u128 << (2 * W::BITS - 2)));
        let s_w2 = b.konst::<W2>(s);
        let d2 = b.zext::<W, W2>(d_safe);
        let ge_s2 = b.cmp::<W2>(Cmp::GeU, dvd, s2);
        let c = b.sub::<W2>(dvd, s2);
        let qw = b.udiv::<W2>(c, d2);
        let is_s = b.cmp::<W2>(Cmp::Eq, qw, s_w2);
        let ndz = bnot(b, dz);
        let win0 = band(b, ge_s2, is_s);
        let win1 = band(b, win0, neg_q);
        let win = band(b, win1, ndz);
        let nwin = bnot(b, win);
        fault = band(b, fault, nwin);
        let shs = b.konst::<W2>(W2::from_u128(u128::from(W::BITS - 1)));
        let smd = b.shl::<W2>(d2, shs);
        let r_sat = b.sub::<W2>(dvd, smd);
        let r_sat_w = b.trunc::<W2, W>(r_sat);
        q_w = b.select::<W>(win, top, q);
        r_w = b.select::<W>(win, r_sat_w, r);
    }
    // CORD ループ。比較の桁供給ビットは元の下位被除数の bit (W-1-i)。
    // fl_a は最後にフラグを書いた比較の被演算値。全反復が top-bit
    // パスなら入口比較の hi が残るので hi で初期化する。
    let mut fl_a = hi;
    let mut tmp_a = hi;
    for i in 0..W::BITS {
        let shn = b.konst::<W>(W::from_u128((W::BITS - 1 - i) as u128));
        let c1s = b.shr_l::<W>(lo, shn);
        let c1 = b.and::<W>(c1s, one);
        let tb = b.and::<W>(tmp_a, top);
        let c2 = b.cmp::<W>(Cmp::Ne, tb, zero);
        let a_sl = b.shl::<W>(tmp_a, one);
        let a_sh = b.or::<W>(a_sl, c1);
        fl_a = b.select::<W>(c2, fl_a, a_sh);
        let subr = b.sub::<W>(a_sh, d);
        let ge = b.cmp::<W>(Cmp::GeU, a_sh, d);
        let take = bor(b, c2, ge);
        tmp_a = b.select::<W>(take, subr, a_sh);
    }
    // フラグ = 入口フォールト時は hi - d、それ以外は最後の比較。
    let fx = b.select::<W>(ef, hi, fl_a);
    let fr = b.sub::<W>(fx, d);
    update_sub_flags::<B, W>(b, fx, d, fr);
    // CF/OF を比較結果から実機の値に直す。
    //   入口フォールト: 比較のまま（hi≥d なので CF=0・OF は減算値）。
    //   DIV 成功: CF = ¬q_msb。
    //   IDIV 成功: CF=0, OF=0（CCOF）。
    //   POSTIDIV フォールト: CF=0（=¬q_msb は q_msb=1 で自動的に 0）。
    let nq = bnot(b, q_msb);
    let cf_t = if signed {
        b.konst::<W32>(0)
    } else {
        pick(b, nq, FLAG_CF)
    };
    let z32 = b.konst::<W32>(0);
    let cf_v = b.select::<W32>(ef, z32, cf_t);
    let a1 = b.xor::<W>(fx, d);
    let a2 = b.xor::<W>(fx, fr);
    let sof = b.and::<W>(a1, a2);
    let sof_n = b.konst::<W>(W::from_u128((W::BITS - 1) as u128));
    let sof_s = b.shr_l::<W>(sof, sof_n);
    let sof_t = b.and::<W>(sof_s, one);
    let of_c = b.cmp::<W>(Cmp::Ne, sof_t, zero);
    let mut of_v = pick(b, of_c, FLAG_OF);
    if signed {
        let succ = bnot(b, fault);
        of_v = b.select::<W32>(succ, z32, of_v);
    }
    let clr = b.konst::<W32>(!(FLAG_CF | FLAG_OF));
    let mut f: B::V<W32> = b.get(eflags_ref());
    f = b.and::<W32>(f, clr);
    f = b.or::<W32>(f, cf_v);
    f = b.or::<W32>(f, of_v);
    b.set(eflags_ref(), f);
    // フォールトは商・剰余を書かずに割り込み 0 を起こす。
    let nf = bnot(b, fault);
    b.if_then(nf, |b| {
        let q_neg = b.sub::<W>(zero, q_w);
        let r_neg = b.sub::<W>(zero, r_w);
        let qs = b.select::<W>(neg_q, q_neg, q_w);
        let rs = b.select::<W>(neg_r, r_neg, r_w);
        wr(b, qs, rs);
        Ok(())
    })?;
    let flen = if b.param::<crate::DivFaultIpParam>() == crate::DIV_FAULT_IP_AT_INSN {
        0
    } else {
        len
    };
    b.if_then(fault, |b| int_real(b, eip, flen, 0, sa, sseg))?;
    Ok(())
}

/// DIV/IDIV r/m8。被除数は AX、商を AL・剰余を AH に置く。
#[allow(clippy::too_many_arguments)]
fn divx8<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    eip: u32,
    len: u32,
    sa: u8,
    sseg: u64,
    mode: u8,
    signed: bool,
) -> Flow<B> {
    let ax32: B::V<W32> = b.get(Gpr(0).state());
    let ax: B::V<W16> = b.trunc::<W32, W16>(ax32);
    let y = rd_w::<B, W8>(b, ea, d)?;
    if mode == 16 {
        // PREIDIV 相当の絶対値化（IDIV のみ）。
        let z16 = b.konst::<W16>(0);
        let z8 = b.konst::<W8>(0);
        let zero32 = b.konst::<W32>(0);
        let one32 = b.konst::<W32>(1);
        let (m_a, m_d, neg_q, neg_r) = if signed {
            let neg_a = b.sub::<W16>(z16, ax);
            let sa16 = b.cmp::<W16>(Cmp::LtS, ax, z16);
            let m_a = b.select::<W16>(sa16, neg_a, ax);
            let neg_d = b.sub::<W8>(z8, y);
            let sd8 = b.cmp::<W8>(Cmp::LtS, y, z8);
            let m_d = b.select::<W8>(sd8, neg_d, y);
            let s1 = b.select::<W32>(sa16, one32, zero32);
            let s2 = b.select::<W32>(sd8, one32, zero32);
            let mut neg_q = b.cmp::<W32>(Cmp::Ne, s1, s2);
            // F1 は REP 接頭辞でも立つ（8088 実機の quirk。`rep idiv`
            // は商の符号が反転する）。
            if d.rep != 0 {
                neg_q = bnot(b, neg_q);
            }
            (m_a, m_d, neg_q, sa16)
        } else {
            let f0 = b.cmp::<W32>(Cmp::Ne, zero32, zero32);
            (ax, y, f0, f0)
        };
        let sh8 = b.konst::<W16>(8);
        let hi16 = b.shr_l::<W16>(m_a, sh8);
        let hi = b.trunc::<W16, W8>(hi16);
        let lo = b.trunc::<W16, W8>(m_a);
        return div_cord::<B, W8, W16, _>(
            b,
            hi,
            lo,
            m_d,
            m_a,
            neg_q,
            neg_r,
            signed,
            eip,
            len,
            sa,
            sseg,
            |b, q, r| {
                sem::write8(b, Gpr(0), false, q);
                sem::write8(b, Gpr(0), true, r);
            },
        );
    }
    // PREIDIV 相当の絶対値化（IDIV のみ）。CORD のフォールト検査
    // は |上位半分| - |除数| の減算を行い、そのフラグが残る。
    let (m_dvd, m_d) = if signed {
        let z16 = b.konst::<W16>(0);
        let neg_a = b.sub::<W16>(z16, ax);
        let sa16 = b.cmp::<W16>(Cmp::LtS, ax, z16);
        let m_a = b.select::<W16>(sa16, neg_a, ax);
        let z8 = b.konst::<W8>(0);
        let neg_d = b.sub::<W8>(z8, y);
        let sd8 = b.cmp::<W8>(Cmp::LtS, y, z8);
        (m_a, b.select::<W8>(sd8, neg_d, y))
    } else {
        (ax, y)
    };
    let (dvd, dvs) = if signed {
        (b.sext::<W16, W32>(ax), b.sext::<W8, W32>(y))
    } else {
        (b.zext::<W16, W32>(ax), b.zext::<W8, W32>(y))
    };
    let sh8 = b.konst::<W16>(8);
    let hi16 = b.shr_l::<W16>(m_dvd, sh8);
    let hi8 = b.trunc::<W16, W8>(hi16);
    let zero = b.konst::<W32>(0);
    let is_zero = b.cmp::<W32>(Cmp::Eq, dvs, zero);
    b.if_then(is_zero, |b| {
        div_fault::<B, W8>(b, hi8, m_d, eip, len, sa, sseg, mode)
    })?;
    let q = if signed {
        b.sdiv::<W32>(dvd, dvs)
    } else {
        b.udiv::<W32>(dvd, dvs)
    };
    let q8: B::V<W8> = b.trunc::<W32, W8>(q);
    let q_back = if signed {
        b.sext::<W8, W32>(q8)
    } else {
        b.zext::<W8, W32>(q8)
    };
    let over = b.cmp::<W32>(Cmp::Ne, q_back, q);
    b.if_then(over, |b| {
        div_fault::<B, W8>(b, hi8, m_d, eip, len, sa, sseg, mode)
    })?;
    let r = if signed {
        b.srem::<W32>(dvd, dvs)
    } else {
        b.urem::<W32>(dvd, dvs)
    };
    let r8: B::V<W8> = b.trunc::<W32, W8>(r);
    sem::write8(b, Gpr(0), false, q8);
    sem::write8(b, Gpr(0), true, r8);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn divx_w<B: Backend, W: Hw, W2: polyisa_sem::Width>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    eip: u32,
    len: u32,
    sa: u8,
    sseg: u64,
    mode: u8,
    signed: bool,
) -> Flow<B> {
    let lo = W::get(b, Gpr(0), d);
    let hi = W::get(b, Gpr(2), d);
    let y = rd_w::<B, W>(b, ea, d)?;
    if mode == 16 {
        // PREIDIV 相当の絶対値化（IDIV のみ）。
        let zw = b.konst::<W>(W::from_u128(0));
        let zero32 = b.konst::<W32>(0);
        let one32 = b.konst::<W32>(1);
        let sh16 = b.konst::<W2>(W2::from_u128(u128::from(W::BITS)));
        let hi_z = b.zext::<W, W2>(hi);
        let lo_z = b.zext::<W, W2>(lo);
        let hi_sh = b.shl::<W2>(hi_z, sh16);
        let dvd = b.or::<W2>(hi_sh, lo_z);
        let z2 = b.konst::<W2>(W2::from_u128(0));
        let (m_dvd, m_d, neg_q, neg_r) = if signed {
            let neg = b.sub::<W2>(z2, dvd);
            let sdvd = b.cmp::<W>(Cmp::LtS, hi, zw);
            let m_dvd = b.select::<W2>(sdvd, neg, dvd);
            let neg_d = b.sub::<W>(zw, y);
            let sd = b.cmp::<W>(Cmp::LtS, y, zw);
            let m_d = b.select::<W>(sd, neg_d, y);
            let s1 = b.select::<W32>(sdvd, one32, zero32);
            let s2 = b.select::<W32>(sd, one32, zero32);
            let mut neg_q = b.cmp::<W32>(Cmp::Ne, s1, s2);
            if d.rep != 0 {
                neg_q = bnot(b, neg_q);
            }
            (m_dvd, m_d, neg_q, sdvd)
        } else {
            let f0 = b.cmp::<W32>(Cmp::Ne, zero32, zero32);
            (dvd, y, f0, f0)
        };
        let m_hi2 = b.shr_l::<W2>(m_dvd, sh16);
        let m_hi = b.trunc::<W2, W>(m_hi2);
        let m_lo = b.trunc::<W2, W>(m_dvd);
        return div_cord::<B, W, W2, _>(
            b,
            m_hi,
            m_lo,
            m_d,
            m_dvd,
            neg_q,
            neg_r,
            signed,
            eip,
            len,
            sa,
            sseg,
            |b, q, r| {
                W::put(b, Gpr(0), d, q);
                W::put(b, Gpr(2), d, r);
            },
        );
    }
    let hiw = if signed {
        b.sext::<W, W2>(hi)
    } else {
        b.zext::<W, W2>(hi)
    };
    let sh = b.konst::<W2>(W2::from_u128(u128::from(W::BITS)));
    let hi_sh = b.shl::<W2>(hiw, sh);
    let low = b.zext::<W, W2>(lo);
    let dvd = b.or::<W2>(hi_sh, low);
    let yw = if signed {
        b.sext::<W, W2>(y)
    } else {
        b.zext::<W, W2>(y)
    };
    // PREIDIV 相当の絶対値化（IDIV のみ）。CORD のフォールト検査
    // は |上位半分| - |除数| の減算を行い、そのフラグが残る。
    let (m_hi, m_d) = if signed {
        let z2 = b.konst::<W2>(W2::from_u128(0));
        let neg = b.sub::<W2>(z2, dvd);
        let sd2 = b.cmp::<W2>(Cmp::LtS, dvd, z2);
        let m2 = b.select::<W2>(sd2, neg, dvd);
        let m_h2 = b.shr_l::<W2>(m2, sh);
        let m_hi = b.trunc::<W2, W>(m_h2);
        let zw = b.konst::<W>(W::from_u128(0));
        let neg_d = b.sub::<W>(zw, y);
        let sdw = b.cmp::<W>(Cmp::LtS, y, zw);
        (m_hi, b.select::<W>(sdw, neg_d, y))
    } else {
        (hi, y)
    };
    let zero = b.konst::<W2>(W2::from_u128(0));
    let is_zero = b.cmp::<W2>(Cmp::Eq, yw, zero);
    b.if_then(is_zero, |b| {
        div_fault::<B, W>(b, m_hi, m_d, eip, len, sa, sseg, mode)
    })?;
    let q = if signed {
        b.sdiv::<W2>(dvd, yw)
    } else {
        b.udiv::<W2>(dvd, yw)
    };
    let q_t: B::V<W> = b.trunc::<W2, W>(q);
    let q_back = if signed {
        b.sext::<W, W2>(q_t)
    } else {
        b.zext::<W, W2>(q_t)
    };
    let over = b.cmp::<W2>(Cmp::Ne, q_back, q);
    b.if_then(over, |b| {
        div_fault::<B, W>(b, m_hi, m_d, eip, len, sa, sseg, mode)
    })?;
    let r = if signed {
        b.srem::<W2>(dvd, yw)
    } else {
        b.urem::<W2>(dvd, yw)
    };
    let r_t: B::V<W> = b.trunc::<W2, W>(r);
    W::put(b, Gpr(0), d, q_t);
    W::put(b, Gpr(2), d, r_t);
    Ok(())
}

/// DAA（27）。AL をパック BCD 加算の結果に補正する。
/// CF/AF は補正の有無、SZP は結果、OF は元値+補正合計の符号あふれ
/// （8088 実測）。
pub fn daa<B: Backend>(b: &mut B) -> Flow<B> {
    let old_al = sem::read8(b, Gpr(0), false);
    let old_cf = read_cf(b);
    let af_in = sem::read_af(b);
    let z8 = b.konst::<W8>(0);
    let nine = b.konst::<W8>(9);
    let f = b.konst::<W8>(0xF);
    let low = b.and::<W8>(old_al, f);
    let gt9 = b.cmp::<W8>(Cmp::LtU, nine, low);
    let adj1 = bor(b, gt9, af_in);
    let six = b.konst::<W8>(6);
    let add1 = b.select::<W8>(adj1, six, z8);
    let al1 = b.add::<W8>(old_al, add1);
    // 第2補正の条件は世代差。8086/8088 は CF | (AL+(AF?0:6)) > 0x9F、
    // 80286 以降は CF | AL > 0x99（SDM 記載どおり。SST 80286 実測）。
    // 8 ビットに折れない幅で比較する（0xFA+6=0x100 も補正対象）。
    let al16: B::V<W16> = b.zext::<W8, W16>(old_al);
    let adj2 = if b.param::<crate::BcdParam>() == crate::BCD_I8088 {
        let add6 = b.select::<W8>(af_in, z8, six);
        let a16: B::V<W16> = b.zext::<W8, W16>(add6);
        let chk = b.add::<W16>(al16, a16);
        let n9f = b.konst::<W16>(0x9F);
        let gt9f = b.cmp::<W16>(Cmp::LtU, n9f, chk);
        bor(b, gt9f, old_cf)
    } else {
        let n99 = b.konst::<W16>(0x99);
        let gt99 = b.cmp::<W16>(Cmp::LtU, n99, al16);
        bor(b, gt99, old_cf)
    };
    let c60 = b.konst::<W8>(0x60);
    let add2 = b.select::<W8>(adj2, c60, z8);
    let v = b.add::<W8>(al1, add2);
    sem::write8(b, Gpr(0), false, v);
    // OF は元値 + 補正合計の符号あふれ（8088 実測）。
    let adj_total = b.add::<W8>(add1, add2);
    let t1 = b.xor::<W8>(old_al, v);
    let t2 = b.xor::<W8>(adj_total, v);
    let s = b.and::<W8>(t1, t2);
    let k80 = b.konst::<W8>(0x80);
    let sm = b.and::<W8>(s, k80);
    let of_take = b.cmp::<W8>(Cmp::Ne, sm, z8);
    let old: B::V<W32> = b.get(eflags_ref());
    let cf = pick(b, adj2, sem::FLAG_CF);
    let af = pick(b, adj1, sem::FLAG_AF);
    let of = pick(b, of_take, sem::FLAG_OF);
    let szp = szp_bits(b, v);
    let keep = b.konst::<W32>(!sem::FLAG_OSZPCA);
    let mut nf = b.and::<W32>(old, keep);
    nf = b.or::<W32>(nf, cf);
    nf = b.or::<W32>(nf, af);
    nf = b.or::<W32>(nf, of);
    nf = b.or::<W32>(nf, szp);
    b.set(eflags_ref(), nf);
    Ok(())
}

/// DAS（2F）。AL をパック BCD 減算の結果に補正する。
/// CF/AF は補正の有無、SZP は結果、OF は元値-補正合計の借りあふれ。
pub fn das<B: Backend>(b: &mut B) -> Flow<B> {
    let old_al = sem::read8(b, Gpr(0), false);
    let old_cf = read_cf(b);
    let af_in = sem::read_af(b);
    let z8 = b.konst::<W8>(0);
    let nine = b.konst::<W8>(9);
    let f = b.konst::<W8>(0xF);
    let low = b.and::<W8>(old_al, f);
    let gt9 = b.cmp::<W8>(Cmp::LtU, nine, low);
    let adj1 = bor(b, gt9, af_in);
    let six = b.konst::<W8>(6);
    let sub1 = b.select::<W8>(adj1, six, z8);
    let al1 = b.sub::<W8>(old_al, sub1);
    // 第2補正の条件は DAA と同じ世代差（80286 実測）。
    let al16: B::V<W16> = b.zext::<W8, W16>(old_al);
    let adj2 = if b.param::<crate::BcdParam>() == crate::BCD_I8088 {
        let add6 = b.select::<W8>(af_in, z8, six);
        let a16: B::V<W16> = b.zext::<W8, W16>(add6);
        let chk = b.add::<W16>(al16, a16);
        let n9f = b.konst::<W16>(0x9F);
        let gt9f = b.cmp::<W16>(Cmp::LtU, n9f, chk);
        bor(b, gt9f, old_cf)
    } else {
        let n99 = b.konst::<W16>(0x99);
        let gt99 = b.cmp::<W16>(Cmp::LtU, n99, al16);
        bor(b, gt99, old_cf)
    };
    let c60 = b.konst::<W8>(0x60);
    let sub2 = b.select::<W8>(adj2, c60, z8);
    let v = b.sub::<W8>(al1, sub2);
    sem::write8(b, Gpr(0), false, v);
    // 80286 では第1補正の引き算のボローも CF に残る（SST 実測:
    // AL=0x00 かつ AF=1 → AL=0xFA, CF=1）。
    let cf_v = if b.param::<crate::BcdParam>() == crate::BCD_I286 {
        let bw = b.cmp::<W8>(Cmp::LtU, old_al, sub1);
        bor(b, adj2, bw)
    } else {
        adj2
    };
    // OF は元値 - 補正合計の借りあふれ（8088 実測）。
    let adj_total = b.add::<W8>(sub1, sub2);
    let t1 = b.xor::<W8>(old_al, adj_total);
    let t2 = b.xor::<W8>(old_al, v);
    let s = b.and::<W8>(t1, t2);
    let k80 = b.konst::<W8>(0x80);
    let sm = b.and::<W8>(s, k80);
    let of_take = b.cmp::<W8>(Cmp::Ne, sm, z8);
    let old: B::V<W32> = b.get(eflags_ref());
    let cf = pick(b, cf_v, sem::FLAG_CF);
    let af = pick(b, adj1, sem::FLAG_AF);
    let of = pick(b, of_take, sem::FLAG_OF);
    let szp = szp_bits(b, v);
    let keep = b.konst::<W32>(!sem::FLAG_OSZPCA);
    let mut nf = b.and::<W32>(old, keep);
    nf = b.or::<W32>(nf, cf);
    nf = b.or::<W32>(nf, af);
    nf = b.or::<W32>(nf, of);
    nf = b.or::<W32>(nf, szp);
    b.set(eflags_ref(), nf);
    Ok(())
}

/// AAA/AAS（37/3F）。AL をアンパック BCD に補正し、必要なら AH を
/// ±1 する。AH±1 と AL±6 は独立に計算する（AL の桁上げは AH に伝搬しない）。
/// 旗ソースは補正時 `AL±6`、非補正時は `AL`。CF/AF は補正の有無、
/// SZP は旗ソースから、OF は補正時だけ `AL±6` の符号あふれ（8088 実測）。
pub fn aaa_aas<B: Backend>(b: &mut B, sub: bool) -> Flow<B> {
    let al = sem::read8(b, Gpr(0), false);
    let ah = sem::read8(b, Gpr(0), true);
    let af_in = sem::read_af(b);
    let z8 = b.konst::<W8>(0);
    let nine = b.konst::<W8>(9);
    let f = b.konst::<W8>(0xF);
    let low = b.and::<W8>(al, f);
    let gt9 = b.cmp::<W8>(Cmp::LtU, nine, low);
    let adj = bor(b, gt9, af_in);
    let six = b.konst::<W8>(6);
    let t = if sub {
        b.sub::<W8>(al, six)
    } else {
        b.add::<W8>(al, six)
    };
    // 旗ソース: 補正時は al±6、非補正時は al（8088・80286 実測）。
    let src = b.select::<W8>(adj, t, al);
    let al_v = b.and::<W8>(src, f);
    if b.param::<crate::BcdParam>() == crate::BCD_I286 {
        // 80286 以降は AX ± 0x106：AL±6 の桁上りが AH に伝搬する
        // （SST 80286 実測）。AL は最後に下位ニブルへマスク。
        let ax = decode::grd16(b, Gpr(0));
        let k = b.konst::<W16>(0x106);
        let adj_ax = if sub {
            b.sub::<W16>(ax, k)
        } else {
            b.add::<W16>(ax, k)
        };
        let ax_v = b.select::<W16>(adj, adj_ax, ax);
        let msk = b.konst::<W16>(0xFF0F);
        let ax_v = b.and::<W16>(ax_v, msk);
        let lo8: B::V<W8> = b.trunc::<W16, W8>(ax_v);
        sem::write8(b, Gpr(0), false, lo8);
        let sh8 = b.konst::<W16>(8);
        let hi: B::V<W16> = b.shr_l::<W16>(ax_v, sh8);
        let hi8: B::V<W8> = b.trunc::<W16, W8>(hi);
        sem::write8(b, Gpr(0), true, hi8);
    } else {
        // AL = src & 0xF。AH は独立に ±1（桁上りは伝搬しない）。
        let one = b.konst::<W8>(1);
        let d1 = b.select::<W8>(adj, one, z8);
        let ah_v = if sub {
            b.sub::<W8>(ah, d1)
        } else {
            b.add::<W8>(ah, d1)
        };
        sem::write8(b, Gpr(0), false, al_v);
        sem::write8(b, Gpr(0), true, ah_v);
    }
    // OF: 補正時は al±6 の符号あふれ、非補正時は 0。
    let t1 = if sub {
        b.xor::<W8>(al, six)
    } else {
        let nt = b.not::<W8>(al);
        b.xor::<W8>(nt, six)
    };
    let t2 = b.xor::<W8>(al, t);
    let s = b.and::<W8>(t1, t2);
    let k80 = b.konst::<W8>(0x80);
    let sm = b.and::<W8>(s, k80);
    let ovf = b.cmp::<W8>(Cmp::Ne, sm, z8);
    let of_take = band(b, ovf, adj);
    let old: B::V<W32> = b.get(eflags_ref());
    let cf = pick(b, adj, sem::FLAG_CF);
    let af = pick(b, adj, sem::FLAG_AF);
    let of = pick(b, of_take, sem::FLAG_OF);
    let szp = szp_bits(b, src);
    let keep = b.konst::<W32>(!sem::FLAG_OSZPCA);
    let mut nf = b.and::<W32>(old, keep);
    nf = b.or::<W32>(nf, cf);
    nf = b.or::<W32>(nf, af);
    nf = b.or::<W32>(nf, of);
    nf = b.or::<W32>(nf, szp);
    b.set(eflags_ref(), nf);
    Ok(())
}

/// AAM（D4 ib）。AL を base で割り商を AH・剰余を AL に置く。
/// SZP は剰余、CF/OF/AF=0（8088 実測）。base=0 は #DE。
pub fn aam<B: Backend>(
    b: &mut B,
    base: u8,
    eip: u32,
    len: u32,
    sa: u8,
    sseg: u64,
    mode: u8,
) -> Flow<B> {
    if base == 0 {
        if mode == 16
            && b.param::<crate::Idiv8Param>() == crate::IDIV8_I286
            && b.param::<crate::FaultAtomicParam>() == crate::FAULT_ATOMIC_ATOMIC
        {
            // i386 系のみ（上の複合条件は世代プロキシ。div_cord 参照）。
            // 80386 の AAM 0 は #DE。全ステータスフラグをクリアして
            // PF=被除数 AL>>1 の偶パリティになる（SST 80386 実測）。
            let al = sem::read8(b, Gpr(0), false);
            let one = b.konst::<W8>(1);
            let sh = b.shr_l::<W8>(al, one);
            let old: B::V<W32> = b.get(eflags_ref());
            let clr = b.konst::<W32>(!sem::FLAG_OSZPCA);
            let f = b.and::<W32>(old, clr);
            let pf = pf_bit::<B, W8>(b, sh);
            let f = b.or::<W32>(f, pf);
            b.set(eflags_ref(), f);
            return int_real(b, eip, 0, 0, sa, sseg);
        }
        if b.param::<crate::BcdParam>() == crate::BCD_I286 && mode == 16 {
            // 80286 の AAM 0 は #DE だが、積まれるフラグは全ステータス
            // クリア + PF=被除数 AL の偶パリティになる（SST 80286 実測）。
            let al = sem::read8(b, Gpr(0), false);
            let old: B::V<W32> = b.get(eflags_ref());
            let clr = b.konst::<W32>(!sem::FLAG_OSZPCA);
            let f = b.and::<W32>(old, clr);
            let pf = pf_bit::<B, W8>(b, al);
            let f = b.or::<W32>(f, pf);
            b.set(eflags_ref(), f);
            return int_real(b, eip, 0, 0, sa, sseg);
        }
        // 8088 の AAM は被除数上位 = 0 の CORD 経路。除数 0 は
        // 入口比較 0 - 0 のフラグを残して #DE（IVT 0 番）になる。
        let z = b.konst::<W8>(0);
        return div_fault::<B, W8>(b, z, z, eip, len, sa, sseg, mode);
    }
    let al = sem::read8(b, Gpr(0), false);
    let bb = b.konst::<W8>(base);
    let q = b.udiv::<W8>(al, bb);
    let r = b.urem::<W8>(al, bb);
    let q16: B::V<W16> = b.zext::<W8, W16>(q);
    let r16: B::V<W16> = b.zext::<W8, W16>(r);
    let eight = b.konst::<W16>(8);
    let hi = b.shl::<W16>(q16, eight);
    let ax = b.or::<W16>(hi, r16);
    decode::gwr16(b, Gpr(0), ax);
    // SZP は剰余（新 AL）から。CF/OF/AF=0（8088 実測）= 論理演算型。
    update_logic_flags(b, r);
    Ok(())
}

/// AAD（D5 ib）。AL = AL + AH*base、AH = 0。
/// 8088 ではこの 8 ビット加算として全旗が更新される。
pub fn aad<B: Backend>(b: &mut B, base: u8) -> Flow<B> {
    let al = sem::read8(b, Gpr(0), false);
    let ah = sem::read8(b, Gpr(0), true);
    let bb = b.konst::<W8>(base);
    let p = b.mul::<W8>(ah, bb);
    let v = b.add::<W8>(al, p);
    sem::write8(b, Gpr(0), false, v);
    let z8 = b.konst::<W8>(0);
    sem::write8(b, Gpr(0), true, z8);
    // 8088 では AL + (AH*base) の 8 ビット加算として全旗が更新される。
    update_add_flags(b, al, p, v);
    Ok(())
}

/// SALC（D6）。CF=1 なら AL=0xFF、0 なら 0x00。旗は不変。
pub fn salc<B: Backend>(b: &mut B) -> Flow<B> {
    let cf = read_cf(b);
    let ff = b.konst::<W8>(0xFF);
    let z8 = b.konst::<W8>(0);
    let v = b.select::<W8>(cf, ff, z8);
    sem::write8(b, Gpr(0), false, v);
    Ok(())
}
