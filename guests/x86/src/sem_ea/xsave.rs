// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! XCR0・FXSAVE/FXRSTOR・XSAVE/XRSTOR 領域の保存および復元（`xgetbv`・`xsetbv`・`xsave_area_mask` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, W128};

use super::gpr_alu::{band, bnot, bor};
use crate::decode::{self, Rm};
use crate::sem::{self, Gpr, Xmm};

/// XGETBV。EAX=XCR0[31:0]、EDX=XCR0[63:32]。ECX≠0 の #GP は
/// モデル化しない。
pub fn xgetbv<B: Backend>(b: &mut B) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    // ECX が 0 でなければ #GP（唯一の XCR 番号は 0）。
    let ecx = decode::grd32(b, Gpr(1));
    let z32 = b.konst::<W32>(0);
    let bad = b.cmp::<W32>(Cmp::Ne, ecx, z32);
    b.if_then(bad, |b| {
        Err(b.raise(GuestException {
            kind: ExceptionKind::Protection,
            code: 0x0D,
            addr: None,
            in_delay_slot: false,
        }))
    })?;
    let x: B::V<W64> = b.get(sem::xcr0_ref());
    let lo = b.trunc::<W64, W32>(x);
    decode::gwr32(b, Gpr(0), lo);
    let k32 = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(x, k32);
    let hi = b.trunc::<W64, W32>(hi64);
    decode::gwr32(b, Gpr(2), hi);
    Ok(())
}

/// XSETBV。XCR0=EDX:EAX。bit0（x87）はハードウェアで常時 1 な
/// ので OR して保持する。未対応成分、TILECFG/TILEDATA の片方だけの
/// 設定、SCALEDATA を AMX 状態なしで設定する要求は #GP。
pub fn xsetbv<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    let lo = decode::grd32(b, Gpr(0));
    let hi = decode::grd32(b, Gpr(2));
    let lo64 = b.zext::<W32, W64>(lo);
    let hi64 = b.zext::<W32, W64>(hi);
    let k32 = b.konst::<W64>(32);
    let his = b.shl::<W64>(hi64, k32);
    let raw = b.or::<W64>(lo64, his);
    let k1 = b.konst::<W64>(1);
    let v = b.or::<W64>(raw, k1);
    let supp: B::V<W64> = b.get(sem::xcomp_supp_ref());
    let nsupp = b.not::<W64>(supp);
    let unsupported = b.and::<W64>(v, nsupp);
    let z64 = b.konst::<W64>(0);
    let bad_supp = b.cmp::<W64>(Cmp::Ne, unsupported, z64);
    let amx_mask = b.konst::<W64>(0x6_0000);
    let amx = b.and::<W64>(v, amx_mask);
    let amx_full = b.cmp::<W64>(Cmp::Eq, amx, amx_mask);
    let amx_partial = b.cmp::<W64>(Cmp::Ne, amx, z64);
    let amx_not_full = bnot(b, amx_full);
    let amx_partial = band(b, amx_partial, amx_not_full);
    let scale_mask = b.konst::<W64>(0x10_0000);
    let scale = b.and::<W64>(v, scale_mask);
    let has_scale = b.cmp::<W64>(Cmp::Ne, scale, z64);
    let amx_not_full2 = bnot(b, amx_full);
    let scale_without_amx = band(b, has_scale, amx_not_full2);
    let bad_amx = bor(b, amx_partial, scale_without_amx);
    let bad = bor(b, bad_supp, bad_amx);
    use polyisa_sem::{ExceptionKind, GuestException};
    b.if_then(bad, |b| {
        Err(b.raise(GuestException {
            kind: ExceptionKind::Protection,
            code: 13,
            addr: Some(u64::from(eip)),
            in_delay_slot: false,
        }))
    })?;
    b.set(sem::xcr0_ref(), v);
    Ok(())
}

/// `a` に定数オフセットを足したアドレス。
pub(super) fn madd<B: Backend>(b: &mut B, a: B::V<W64>, off: u64) -> B::V<W64> {
    let k = b.konst::<W64>(off);
    b.add::<W64>(a, k)
}

/// `c` が真なら `v` を書き、偽なら既存値を読み戻して書き戻す
/// 条件付きストア。XSAVE が RFBM 外の成分を書かない振る舞いの
/// 近似で、偽でもアクセス自体は行われる（限界検査・ライト
/// ペーパーの副作用は残る）。
fn cstore<B: Backend, W: decode::Hw>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    v: B::V<W>,
    c: B::B,
) -> Result<(), B::Exit> {
    let old: B::V<W> = decode::mem_load(b, a, wseg)?;
    let nv = b.select::<W>(c, v, old);
    decode::mem_store::<B, W>(b, a, wseg, nv)
}

/// FXSAVE/XSAVE 共通の先行 512 バイトを書く。`w87`/`wsse` が
/// 偽の成分は `cstore` 経由で既存値を書き戻す（XSAVE の
/// RFBM ∩ XCR0 反映）。
/// レイアウト: FCW(0)+FSW|TOP(2)+FTW(4)+FOP(6)+FIP(8)+FDP(16)
/// +MXCSR(24)+MASK(28)+ST0-7(32-,16B毎: sig@0,exp@8)
/// +XMM(160-,16B毎。m64 は XMM8-15 が +288 以降)。
/// 64 バイト境界整列の #GP はモデル化しない。
/// 公開の理由: Linux のシグナルフレームの fpstate もこの
/// 配置なので、os-linux が `wseg=None` で呼び直す。
pub fn fxsave_area<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    mode: u8,
    w87: B::B,
    wsse: B::B,
) -> Flow<B> {
    let fcw: B::V<W16> = b.get(sem::fcw_ref());
    cstore::<B, W16>(b, a, wseg, fcw, w87)?;
    let a2 = madd(b, a, 2);
    let fsw: B::V<W16> = b.get(sem::fsw_ref());
    let top: B::V<W16> = b.get(sem::top_ref());
    let k7 = b.konst::<W16>(7);
    let t3 = b.and::<W16>(top, k7);
    let k11 = b.konst::<W16>(11);
    let tbits = b.shl::<W16>(t3, k11);
    let fswv = b.or::<W16>(fsw, tbits);
    cstore::<B, W16>(b, a2, wseg, fswv, w87)?;
    // FTW（簡約形、1 ビット/物理スロット）: empty だけが 0。
    let ftw_full: B::V<W16> = b.get(sem::ftw_ref());
    let mut ftw = b.konst::<W8>(0);
    for i in 0..8u16 {
        let sh = b.konst::<W16>(i * 2);
        let shifted = b.shr_l::<W16>(ftw_full, sh);
        let three16 = b.konst::<W16>(3);
        let tag = b.and::<W16>(shifted, three16);
        let empty = b.cmp::<W16>(Cmp::Eq, tag, three16);
        let non = sem::bit_not(b, empty);
        let bit = b.konst::<W8>(1u8 << i);
        let z8 = b.konst::<W8>(0);
        let sel = b.select::<W8>(non, bit, z8);
        ftw = b.or::<W8>(ftw, sel);
    }
    let a4 = madd(b, a, 4);
    let ftw16 = b.zext::<W8, W16>(ftw);
    cstore::<B, W16>(b, a4, wseg, ftw16, w87)?;
    let a6 = madd(b, a, 6);
    let fop: B::V<W16> = b.get(sem::fop_ref());
    cstore::<B, W16>(b, a6, wseg, fop, w87)?;
    let a8 = madd(b, a, 8);
    let fip: B::V<W64> = b.get(sem::fip_ref());
    let a16 = madd(b, a, 16);
    let fdp: B::V<W64> = b.get(sem::fdp_ref());
    if mode == 64 {
        cstore::<B, W64>(b, a8, wseg, fip, w87)?;
        cstore::<B, W64>(b, a16, wseg, fdp, w87)?;
    } else {
        let fip32: B::V<W32> = b.trunc::<W64, W32>(fip);
        cstore::<B, W32>(b, a8, wseg, fip32, w87)?;
        let a12 = madd(b, a, 12);
        let fcs: B::V<W16> = b.get(sem::fcs_ref());
        let fcs32 = b.zext::<W16, W32>(fcs);
        cstore::<B, W32>(b, a12, wseg, fcs32, w87)?;
        let fdp32: B::V<W32> = b.trunc::<W64, W32>(fdp);
        cstore::<B, W32>(b, a16, wseg, fdp32, w87)?;
        let a20 = madd(b, a, 20);
        let fds: B::V<W16> = b.get(sem::fds_ref());
        let fds32 = b.zext::<W16, W32>(fds);
        cstore::<B, W32>(b, a20, wseg, fds32, w87)?;
    }
    let mx: B::V<W32> = b.get(sem::mxcsr_ref());
    let a24 = madd(b, a, 24);
    cstore::<B, W32>(b, a24, wseg, mx, wsse)?;
    let a28 = madd(b, a, 28);
    let mm = b.konst::<W32>(0xFFBF);
    cstore::<B, W32>(b, a28, wseg, mm, wsse)?;
    // ST0-7 のデータ領域は論理順（ST(0) から）。簡約 FTW のビット順だけが物理順。
    for i in 0..8u64 {
        let ii = b.konst::<W16>(i as u16);
        let summed = b.add::<W16>(top, ii);
        let slot = b.and::<W16>(summed, k7);
        let (sig, exp) = sem::read_st(b, slot);
        let asig = madd(b, a, 32 + 16 * i);
        cstore::<B, W64>(b, asig, wseg, sig, w87)?;
        let aexp = madd(b, a, 40 + 16 * i);
        cstore::<B, W16>(b, aexp, wseg, exp, w87)?;
    }
    // XMM のストアは 128 ビット幅なので `cstore`（Hw 制約）では
    // なく読み戻し+生ストアで実装する。XMM の map 経路メモリ
    // アクセスは既存と同じく wseg の限界検査を行わない。
    let nx = if mode == 64 { 16u64 } else { 8 };
    for i in 0..nx {
        let xv: B::V<W128> = b.get(sem::xmm_ref(Xmm(i as u8)));
        let ax = madd(b, a, 160 + 16 * i);
        let old: B::V<W128> = b.load::<W128>(ax, sem::DATA_READ)?;
        let nv = b.select::<W128>(wsse, xv, old);
        b.store::<W128>(ax, nv, sem::DATA_WRITE)?;
    }
    Ok(())
}

/// FXRSTOR/XRSTOR 共通の先行 512 バイトからの復元。成分ごとに
/// 「領域の値で復元 (`r*`)」「初期値に戻す (`i*`)」を選び、
/// 両方偽なら現状を保つ（XRSTOR の RFBM 外成分）。
/// `cstore` と同様の近似で、RFBM 外の成分も値は読み込む
/// （読み出し側の副作用は残るが状態には反映しない）。
/// 公開の理由: rt_sigreturn が fpstate（同じ配置）から
/// 復元するとき os-linux 側から呼ぶ。
pub fn fxrstor_area<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    mode: u8,
    rst: B::V<W64>,
    ini: B::V<W64>,
) -> Flow<B> {
    let r87 = mask_bit(b, rst, 0);
    let rsse = mask_bit(b, rst, 1);
    let i87 = mask_bit(b, ini, 0);
    let isse = mask_bit(b, ini, 1);
    let fcw_m: B::V<W16> = decode::mem_load(b, a, wseg)?;
    let fcw_i = b.konst::<W16>(0x037F);
    let fcw_c = b.get(sem::fcw_ref());
    let t1 = b.select::<W16>(i87, fcw_i, fcw_c);
    let fcw_n = b.select::<W16>(r87, fcw_m, t1);
    b.set(sem::fcw_ref(), fcw_n);
    // FSW の bit11-13 は TOP。復元値から取り出して別フィールドへ。
    let a2 = madd(b, a, 2);
    let fsw_m: B::V<W16> = decode::mem_load(b, a2, wseg)?;
    let k7 = b.konst::<W16>(7);
    let k11 = b.konst::<W16>(11);
    let fsw_sh = b.shr_l::<W16>(fsw_m, k11);
    let top_m = b.and::<W16>(fsw_sh, k7);
    let top_c = b.get(sem::top_ref());
    let top_i = b.konst::<W16>(0);
    let t2 = b.select::<W16>(i87, top_i, top_c);
    let top_n = b.select::<W16>(r87, top_m, t2);
    b.set(sem::top_ref(), top_n);
    let fsw_c = b.get(sem::fsw_ref());
    let ktop = b.konst::<W16>(0xC7FF);
    let fsw_keep = b.and::<W16>(fsw_m, ktop);
    let fsw_i = b.konst::<W16>(0);
    let t3 = b.select::<W16>(i87, fsw_i, fsw_c);
    let fsw_n = b.select::<W16>(r87, fsw_keep, t3);
    b.set(sem::fsw_ref(), fsw_n);
    let a6 = madd(b, a, 6);
    let fop_m: B::V<W16> = decode::mem_load(b, a6, wseg)?;
    let fop_i = b.konst::<W16>(0);
    let fop_c = b.get(sem::fop_ref());
    let tfop = b.select::<W16>(i87, fop_i, fop_c);
    let fop_n = b.select::<W16>(r87, fop_m, tfop);
    b.set(sem::fop_ref(), fop_n);
    let a8 = madd(b, a, 8);
    let a16 = madd(b, a, 16);
    let z64i = b.konst::<W64>(0);
    let z64j = b.konst::<W64>(0);
    let z16i = b.konst::<W16>(0);
    if mode == 64 {
        let fip_m: B::V<W64> = decode::mem_load(b, a8, wseg)?;
        let fip_c = b.get(sem::fip_ref());
        let tfip = b.select::<W64>(i87, z64i, fip_c);
        let fip_n = b.select::<W64>(r87, fip_m, tfip);
        b.set(sem::fip_ref(), fip_n);
        let fdp_m: B::V<W64> = decode::mem_load(b, a16, wseg)?;
        let fdp_c = b.get(sem::fdp_ref());
        let tfdp = b.select::<W64>(i87, z64j, fdp_c);
        let fdp_n = b.select::<W64>(r87, fdp_m, tfdp);
        b.set(sem::fdp_ref(), fdp_n);
    } else {
        let fip32: B::V<W32> = decode::mem_load(b, a8, wseg)?;
        let fip_m = b.zext::<W32, W64>(fip32);
        let fip_c = b.get(sem::fip_ref());
        let tfip = b.select::<W64>(i87, z64i, fip_c);
        let fip_n = b.select::<W64>(r87, fip_m, tfip);
        b.set(sem::fip_ref(), fip_n);
        let a12 = madd(b, a, 12);
        let fcs32: B::V<W32> = decode::mem_load(b, a12, wseg)?;
        let fcs_m = b.trunc::<W32, W16>(fcs32);
        let fcs_c = b.get(sem::fcs_ref());
        let tfcs = b.select::<W16>(i87, z16i, fcs_c);
        let fcs_n = b.select::<W16>(r87, fcs_m, tfcs);
        b.set(sem::fcs_ref(), fcs_n);
        let fdp32: B::V<W32> = decode::mem_load(b, a16, wseg)?;
        let fdp_m = b.zext::<W32, W64>(fdp32);
        let fdp_c = b.get(sem::fdp_ref());
        let tfdp = b.select::<W64>(i87, z64j, fdp_c);
        let fdp_n = b.select::<W64>(r87, fdp_m, tfdp);
        b.set(sem::fdp_ref(), fdp_n);
        let a20 = madd(b, a, 20);
        let fds32: B::V<W32> = decode::mem_load(b, a20, wseg)?;
        let fds_m = b.trunc::<W32, W16>(fds32);
        let fds_c = b.get(sem::fds_ref());
        let tfds = b.select::<W16>(i87, z16i, fds_c);
        let fds_n = b.select::<W16>(r87, fds_m, tfds);
        b.set(sem::fds_ref(), fds_n);
    }
    let a4 = madd(b, a, 4);
    let ftw_m8: B::V<W8> = decode::mem_load(b, a4, wseg)?;
    let ftw_m = b.zext::<W8, W16>(ftw_m8);
    for i in 0..8u16 {
        let asig = madd(b, a, 32 + 16 * u64::from(i));
        let sig_m: B::V<W64> = decode::mem_load(b, asig, wseg)?;
        let aexp = madd(b, a, 40 + 16 * u64::from(i));
        let exp_m: B::V<W16> = decode::mem_load(b, aexp, wseg)?;
        // メモリ上の論理 ST(i) は、復元後 TOP を使って物理スロット
        // (TOP+i)&7 へ戻る。
        let ii = b.konst::<W16>(i);
        let summed = b.add::<W16>(top_n, ii);
        let phys = b.and::<W16>(summed, k7);
        let (s_c, e_c) = sem::read_st(b, phys);
        let z64 = b.konst::<W64>(0);
        let z16 = b.konst::<W16>(0);
        let s_t = b.select::<W64>(i87, z64, s_c);
        let e_t = b.select::<W16>(i87, z16, e_c);
        let s_n = b.select::<W64>(r87, sig_m, s_t);
        let e_n = b.select::<W16>(r87, exp_m, e_t);
        sem::write_st_data(b, phys, s_n, e_n);
        // 簡約 FTW は物理ビット順。0 なら empty、1 なら値から full tag を再計算する。
        let ftw_sh = b.shr_l::<W16>(ftw_m, phys);
        let one16 = b.konst::<W16>(1);
        let nonbit = b.and::<W16>(ftw_sh, one16);
        let z16b = b.konst::<W16>(0);
        let nonempty = b.cmp::<W16>(Cmp::Ne, nonbit, z16b);
        let empty_tag = b.konst::<W16>(3);
        let value_tag = sem::x87_tag_from_value(b, s_n, e_n);
        let mem_tag = b.select::<W16>(nonempty, value_tag, empty_tag);
        let old_tag = sem::x87_read_tag(b, phys);
        let init_tag = b.select::<W16>(i87, empty_tag, old_tag);
        let tag_n = b.select::<W16>(r87, mem_tag, init_tag);
        sem::x87_write_tag(b, phys, tag_n);
    }
    let a24 = madd(b, a, 24);
    let mx_m: B::V<W32> = decode::mem_load(b, a24, wseg)?;
    let mx_i = b.konst::<W32>(0x1F80);
    let mx_c = b.get(sem::mxcsr_ref());
    let t4 = b.select::<W32>(isse, mx_i, mx_c);
    let mx_n = b.select::<W32>(rsse, mx_m, t4);
    b.set(sem::mxcsr_ref(), mx_n);
    let nx = if mode == 64 { 16 } else { 8 };
    for i in 0..nx {
        let ax = madd(b, a, 160 + 16 * i as u64);
        let x_m: B::V<W128> = b.load::<W128>(ax, sem::DATA_READ)?;
        let x_c = b.get(sem::xmm_ref(Xmm(i as u8)));
        let z128 = b.konst::<W128>(0);
        let t5 = b.select::<W128>(isse, z128, x_c);
        let x_n = b.select::<W128>(rsse, x_m, t5);
        b.set(sem::xmm_ref(Xmm(i as u8)), x_n);
    }
    Ok(())
}

/// XSAVE 系の成分マスク。RFBM（EDX:EAX）∩ XCR0。
fn xsave_mask<B: Backend>(b: &mut B) -> B::V<W64> {
    let lo = decode::grd32(b, Gpr(0));
    let hi = decode::grd32(b, Gpr(2));
    let lo64 = b.zext::<W32, W64>(lo);
    let hi64 = b.zext::<W32, W64>(hi);
    let k32 = b.konst::<W64>(32);
    let his = b.shl::<W64>(hi64, k32);
    let rfbm = b.or::<W64>(lo64, his);
    let x0 = b.get(sem::xcr0_ref());
    b.and::<W64>(rfbm, x0)
}

/// マスク `m` の `bit` が立っていれば真。
fn mask_bit<B: Backend>(b: &mut B, m: B::V<W64>, bit: u64) -> B::B {
    let k = b.konst::<W64>(1u64 << bit);
    let v = b.and::<W64>(m, k);
    let z = b.konst::<W64>(0);
    b.cmp::<W64>(Cmp::Ne, v, z)
}

/// 定数真偽値。
pub(super) fn bool_k<B: Backend>(b: &mut B, v: bool) -> B::B {
    let z = b.konst::<W8>(0);
    let op = if v { Cmp::Eq } else { Cmp::Ne };
    b.cmp::<W8>(op, z, z)
}

/// FXSAVE。512 バイトの x87+SSE イメージを書く。
pub fn fxsave<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8) -> Flow<B> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    let a = *a;
    let wseg = *wseg;
    let t = bool_k::<B>(b, true);
    fxsave_area(b, a, wseg, mode, t, t)
}

/// FXRSTOR。512 バイトの x87+SSE イメージで全成分を復元する。
/// 初期化は起きない。
pub fn fxrstor<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8) -> Flow<B> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    let a = *a;
    let wseg = *wseg;
    let rst = b.konst::<W64>(3);
    let ini = b.konst::<W64>(0);
    fxrstor_area(b, a, wseg, mode, rst, ini)
}

/// XSAVE 領域への 128 ビット store。`wseg` 経路が W128 を
/// 持たないので、既存の YMMH と同じく 2 本の W64 に分解する。
fn xsave_store128<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    v: B::V<W128>,
) -> Result<(), B::Exit> {
    let lo: B::V<W64> = b.trunc::<W128, W64>(v);
    let sh = b.konst::<W128>(64);
    let vs = b.shr_l::<W128>(v, sh);
    let hi: B::V<W64> = b.trunc::<W128, W64>(vs);
    decode::mem_store::<B, W64>(b, a, wseg, lo)?;
    let ah = madd(b, a, 8);
    decode::mem_store::<B, W64>(b, ah, wseg, hi)
}

/// `xsave_store128` と対になる 128 ビット load。
fn xsave_load128<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
) -> Result<B::V<W128>, B::Exit> {
    let lo: B::V<W64> = decode::mem_load(b, a, wseg)?;
    let ah = madd(b, a, 8);
    let hi: B::V<W64> = decode::mem_load(b, ah, wseg)?;
    let sh = b.konst::<W128>(64);
    let hiz = b.zext::<W64, W128>(hi);
    let hi128 = b.shl::<W128>(hiz, sh);
    let loz = b.zext::<W64, W128>(lo);
    Ok(b.or::<W128>(loz, hi128))
}

/// XSAVE/XSAVEOPT。先行 512 バイトは RFBM ∩ XCR0 の成分だけ
/// 書き、+512 の XSTATE_BV では RFBM 内のビットを立て、RFBM 外の
/// 既存ビットを残す。XINUSE は全成分使用中と近似する。
/// XSAVEOPT の省略最適化と監査値はモデル化しない。XSAVEC の
/// 圧縮レイアウトはインタプリタ層の具体値実行で扱う。
pub fn xsave<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8) -> Flow<B> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    xsave_align_chk(b, *a)?;
    let m = xsave_mask(b);
    xsave_area_mask(b, *a, *wseg, mode, m)
}

/// XSAVE/XRSTOR/FXSAVE 系の 64 バイト整列検査。違反は #GP。
pub fn xsave_align_chk<B: Backend>(b: &mut B, a: B::V<W64>) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    let m63 = b.konst::<W64>(63);
    let low = b.and::<W64>(a, m63);
    let z64 = b.konst::<W64>(0);
    let bad = b.cmp::<W64>(Cmp::Ne, low, z64);
    b.if_then(bad, |b| {
        Err(b.raise(GuestException {
            kind: ExceptionKind::Protection,
            code: 0x0D,
            addr: None,
            in_delay_slot: false,
        }))
    })
}

/// XSAVE の標準レイアウトを、明示した成分マスクで書く。
/// Linux のシグナルフレームはゲストレジスタ EDX:EAX を経由せず、
/// OS が許可した user xfeatures を使うため公開する。
pub fn xsave_area_mask<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    mode: u8,
    m: B::V<W64>,
) -> Flow<B> {
    let w87 = mask_bit(b, m, 0);
    let wsse = mask_bit(b, m, 1);
    let wymm = mask_bit(b, m, 2);
    fxsave_area(b, a, wseg, mode, w87, wsse)?;
    // XSTATE_BV だけを更新し、RFBM 外のビットは既存値から残す。
    // XCOMP_BV と予約域は XSAVE が書き換えない。
    let a512 = madd(b, a, 512);
    let old_xbv: B::V<W64> = decode::mem_load(b, a512, wseg)?;
    let nm = b.not::<W64>(m);
    let keep = b.and::<W64>(old_xbv, nm);
    let xbv = b.or::<W64>(keep, m);
    decode::mem_store::<B, W64>(b, a512, wseg, xbv)?;
    // YMMH 成分（+576、YMM0-15 の上位 128 ビット）。W128 の
    // メモリアクセスは wseg 経路がないので 2 本の W64 に分解する。
    // 成分が RFBM∩XCR0 から外れるモデルでは領域外を触らないよう
    // 条件領域にする（AVX 非対応モデルの回帰防止）。
    b.if_then(wymm, |b| {
        for i in 0..16u8 {
            let v: B::V<W128> = b.get(sem::ymm_hi_ref(Xmm(i)));
            let ah = madd(b, a, 576 + u64::from(i) * 16);
            xsave_store128(b, ah, wseg, v)?;
        }
        Ok(())
    })?;
    // AVX-512 の標準レイアウト。MPX/APX 領域を避けた実機どおりの
    // 固定オフセットを使う。opmask=0x440、ZMM_Hi256=0x480、
    // Hi16_ZMM=0x680。
    let wopmask = mask_bit(b, m, 5);
    b.if_then(wopmask, |b| {
        for i in 0..8u8 {
            let v: B::V<W64> = b.get(sem::kref(i));
            let ah = madd(b, a, 0x440 + u64::from(i) * 8);
            decode::mem_store::<B, W64>(b, ah, wseg, v)?;
        }
        Ok(())
    })?;
    let wzmmhi = mask_bit(b, m, 6);
    b.if_then(wzmmhi, |b| {
        for r in 0..16u8 {
            for part in 2..4usize {
                let v: B::V<W128> = b.get(sem::zreg_ref(r, part));
                let ah = madd(b, a, 0x480 + u64::from(r) * 32 + (part as u64 - 2) * 16);
                xsave_store128(b, ah, wseg, v)?;
            }
        }
        Ok(())
    })?;
    let whi16 = mask_bit(b, m, 7);
    b.if_then(whi16, |b| {
        for r in 16..32u8 {
            for part in 0..4usize {
                let v: B::V<W128> = b.get(sem::zreg_ref(r, part));
                let ah = madd(b, a, 0x680 + u64::from(r - 16) * 64 + part as u64 * 16);
                xsave_store128(b, ah, wseg, v)?;
            }
        }
        Ok(())
    })?;
    // APX EGPR 成分（0x3c0、r16-r31）。MPX が使っていた
    // 128 バイトを再利用する。
    let wapx = mask_bit(b, m, 19);
    b.if_then(wapx, |b| {
        for i in 0..16u8 {
            let v: B::V<W64> = b.get(sem::x_ref(Gpr(16 + i)));
            let ah = madd(b, a, 0x3c0 + u64::from(i) * 8);
            decode::mem_store::<B, W64>(b, ah, wseg, v)?;
        }
        Ok(())
    })?;
    // PKRU 成分（bit9、0xA80、8 バイト）。0x680 から始まる
    // Hi16_ZMM の終端 0xa80 直後の空きを使う。
    let wpkru = mask_bit(b, m, 9);
    b.if_then(wpkru, |b| {
        let v: B::V<W64> = b.get(sem::pkru_ref());
        let ah = madd(b, a, 0xa80);
        decode::mem_store::<B, W64>(b, ah, wseg, v)?;
        Ok(())
    })?;
    // AMX。実機の標準レイアウトでは XTILECFG=0xac0（64
    // バイト）、XTILEDATA=0xb00（8192 バイト）。この配置は
    // CPUID leaf D の成分情報と対にする。
    let wtilecfg = mask_bit(b, m, 17);
    b.if_then(wtilecfg, |b| {
        for i in 0..8usize {
            let v: B::V<W64> = b.get(sem::tilecfg_qref(i));
            let ah = madd(b, a, 0xac0 + i as u64 * 8);
            decode::mem_store::<B, W64>(b, ah, wseg, v)?;
        }
        Ok(())
    })?;
    let wtiledata = mask_bit(b, m, 18);
    b.if_then(wtiledata, |b| {
        for i in 0..1024usize {
            let v: B::V<W64> = b.get(sem::tmm_qref(i));
            let ah = madd(b, a, 0xb00 + i as u64 * 8);
            decode::mem_store::<B, W64>(b, ah, wseg, v)?;
        }
        Ok(())
    })?;
    // ACE SCALEDATA（0x2b00、128 バイト）。
    let wscale = mask_bit(b, m, 20);
    b.if_then(wscale, |b| {
        for i in 0..16usize {
            let v: B::V<W64> = b.get(sem::scaledata_qref(i));
            let ah = madd(b, a, 0x2b00 + i as u64 * 8);
            decode::mem_store::<B, W64>(b, ah, wseg, v)?;
        }
        Ok(())
    })
}

/// XSAVE 成分のうち `m` に含まれるものを初期値へ戻す。
/// Linux の sigreturn がフレームにない user xfeature を初期化するために使う。
pub fn xrstor_init_mask<B: Backend>(b: &mut B, m: B::V<W64>) -> Flow<B> {
    let i87 = mask_bit(b, m, 0);
    b.if_then(i87, |b| {
        let cw = b.konst::<W16>(0x037F);
        b.set(sem::fcw_ref(), cw);
        let z16 = b.konst::<W16>(0);
        b.set(sem::fsw_ref(), z16);
        b.set(sem::top_ref(), z16);
        let empty = b.konst::<W16>(0xffff);
        b.set(sem::ftw_ref(), empty);
        let z64 = b.konst::<W64>(0);
        b.set(sem::fip_ref(), z64);
        b.set(sem::fdp_ref(), z64);
        b.set(sem::fcs_ref(), z16);
        b.set(sem::fds_ref(), z16);
        b.set(sem::fop_ref(), z16);
        for i in 0..8usize {
            b.set(sem::st_sig_ref(i), z64);
            b.set(sem::st_exp_ref(i), z16);
        }
        Ok(())
    })?;
    let isse = mask_bit(b, m, 1);
    b.if_then(isse, |b| {
        let mx = b.konst::<W32>(0x1F80);
        b.set(sem::mxcsr_ref(), mx);
        let z: B::V<W128> = b.konst::<W128>(0);
        for i in 0..16u8 {
            b.set(sem::xmm_ref(Xmm(i)), z);
        }
        Ok(())
    })?;
    let iymm = mask_bit(b, m, 2);
    b.if_then(iymm, |b| {
        let z: B::V<W128> = b.konst::<W128>(0);
        for i in 0..16u8 {
            b.set(sem::ymm_hi_ref(Xmm(i)), z);
            sem::clear_zmm_hi(b, (Xmm(i)).0);
        }
        Ok(())
    })?;
    let iopm = mask_bit(b, m, 5);
    b.if_then(iopm, |b| {
        let z = b.konst::<W64>(0);
        for i in 0..8u8 {
            b.set(sem::kref(i), z);
        }
        Ok(())
    })?;
    for (bit, parts, first, last) in [(6u64, 2..4usize, 0u8, 16u8), (7, 0..4usize, 16, 32)] {
        let iz = mask_bit(b, m, bit);
        b.if_then(iz, |b| {
            let z: B::V<W128> = b.konst::<W128>(0);
            for r in first..last {
                for part in parts.clone() {
                    b.set(sem::zreg_ref(r, part), z);
                }
            }
            Ok(())
        })?;
    }
    let itcfg = mask_bit(b, m, 17);
    b.if_then(itcfg, |b| {
        let z = b.konst::<W64>(0);
        for i in 0..8usize {
            b.set(sem::tilecfg_qref(i), z);
        }
        Ok(())
    })?;
    let itdata = mask_bit(b, m, 18);
    b.if_then(itdata, |b| {
        let z = b.konst::<W64>(0);
        for i in 0..1024usize {
            b.set(sem::tmm_qref(i), z);
        }
        Ok(())
    })?;
    let iscale = mask_bit(b, m, 20);
    b.if_then(iscale, |b| {
        let v = b.konst::<W64>(0x7f7f_7f7f_7f7f_7f7f);
        for i in 0..16usize {
            b.set(sem::scaledata_qref(i), v);
        }
        Ok(())
    })?;
    let iapx = mask_bit(b, m, 19);
    b.if_then(iapx, |b| {
        let z = b.konst::<W64>(0);
        for i in 0..16u8 {
            b.set(sem::x_ref(Gpr(16 + i)), z);
        }
        Ok(())
    })
}

/// XRSTOR。成分 i∈RFBM∩XCR0 は領域の XSTATE_BV ビットが立てば
/// 復元、立たなければ初期値に戻す。RFBM 外の成分は手付かず。
/// MXCSR 予約ビット・XSTATE_BV 不整合の #GP はモデル化しない。
pub fn xrstor<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8) -> Flow<B> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    xsave_align_chk(b, *a)?;
    // XSTATE_BV に XCR0 で有効でない成分 bit がある復元は #GP。
    let a512 = madd(b, *a, 512);
    let xbv: B::V<W64> = decode::mem_load(b, a512, *wseg)?;
    let x0 = b.get(sem::xcr0_ref());
    let nx0 = b.not::<W64>(x0);
    let outside = b.and::<W64>(xbv, nx0);
    let z64 = b.konst::<W64>(0);
    let bad_bv = b.cmp::<W64>(Cmp::Ne, outside, z64);
    use polyisa_sem::{ExceptionKind, GuestException};
    b.if_then(bad_bv, |b| {
        Err(b.raise(GuestException {
            kind: ExceptionKind::Protection,
            code: 13,
            addr: None,
            in_delay_slot: false,
        }))
    })?;
    let m = xsave_mask(b);
    xrstor_area_mask(b, *a, *wseg, mode, m)
}

/// XRSTOR の標準レイアウトを、明示した成分マスクで読む。
/// Linux の rt_sigreturn はゲストレジスタ EDX:EAX を経由せず、
/// sigframe の user xfeatures と OS 許可成分の交差を使う。
pub fn xrstor_area_mask<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    mode: u8,
    m: B::V<W64>,
) -> Flow<B> {
    let a512 = madd(b, a, 512);
    let xbv: B::V<W64> = decode::mem_load(b, a512, wseg)?;
    let rst = b.and::<W64>(m, xbv);
    let nxbv = b.not::<W64>(xbv);
    let ini = b.and::<W64>(m, nxbv);
    fxrstor_area(b, a, wseg, mode, rst, ini)?;
    // 標準形式の XRSTOR では、RFBM[1] と RFBM[2] のどちらかが
    // 立っていれば XSTATE_BV[1] の有無に関係なく MXCSR を legacy
    // 領域から読む。XMM の初期化は fxrstor_area 側の規則のまま。
    let sse_or_avx = b.konst::<W64>(0x6);
    let mxreq = b.and::<W64>(m, sse_or_avx);
    let z64mx = b.konst::<W64>(0);
    let load_mx = b.cmp::<W64>(Cmp::Ne, mxreq, z64mx);
    b.if_then(load_mx, |b| {
        let a24 = madd(b, a, 24);
        let mx: B::V<W32> = decode::mem_load(b, a24, wseg)?;
        // MXCSR の予約 bit（上位 16 ビット）が立つ復元は #GP。
        let hi16 = b.konst::<W32>(0xffff_0000);
        let rsvd = b.and::<W32>(mx, hi16);
        let z32 = b.konst::<W32>(0);
        let bad_mx = b.cmp::<W32>(Cmp::Ne, rsvd, z32);
        b.if_then(bad_mx, |b| {
            use polyisa_sem::{ExceptionKind, GuestException};
            Err(b.raise(GuestException {
                kind: ExceptionKind::Protection,
                code: 13,
                addr: None,
                in_delay_slot: false,
            }))
        })?;
        b.set(sem::mxcsr_ref(), mx);
        Ok(())
    })?;
    // YMMH 成分（+576）。`rst` が立つときだけ領域を読み、`ini`
    // なら読まずに 0 を書く。両方偽なら領域も状態も触らない
    // （xsave 側と同じ回帰防止）。`rst`/`ini` は排他。
    let rymm = mask_bit(b, rst, 2);
    let iymm = mask_bit(b, ini, 2);
    b.if_then(rymm, |b| {
        for i in 0..16u8 {
            let ah = madd(b, a, 576 + u64::from(i) * 16);
            let ah8 = madd(b, ah, 8);
            let lo: B::V<W64> = decode::mem_load(b, ah, wseg)?;
            let hi: B::V<W64> = decode::mem_load(b, ah8, wseg)?;
            let sh = b.konst::<W128>(64);
            let hiz = b.zext::<W64, W128>(hi);
            let hi128 = b.shl::<W128>(hiz, sh);
            let loz = b.zext::<W64, W128>(lo);
            let vm = b.or::<W128>(loz, hi128);
            b.set(sem::ymm_hi_ref(Xmm(i)), vm);
            sem::clear_zmm_hi(b, (Xmm(i)).0);
        }
        Ok(())
    })?;
    b.if_then(iymm, |b| {
        let z: B::V<W128> = b.konst::<W128>(0);
        for i in 0..16u8 {
            b.set(sem::ymm_hi_ref(Xmm(i)), z);
            sem::clear_zmm_hi(b, (Xmm(i)).0);
        }
        Ok(())
    })?;
    // AVX-512 成分。bit が XSTATE_BV にあれば領域から復元し、
    // なければ RFBM∩XCR0 の成分は初期値（0）に戻す。
    for (bit, off, parts, first, last) in [
        (6u64, 0x480u64, 2..4usize, 0u8, 16u8),
        (7, 0x680, 0..4usize, 16, 32),
    ] {
        let rstz = mask_bit(b, rst, bit);
        b.if_then(rstz, |b| {
            for r in first..last {
                for part in parts.clone() {
                    let stride = if bit == 6 { 32 } else { 64 };
                    let row = if bit == 6 {
                        u64::from(r)
                    } else {
                        u64::from(r - 16)
                    };
                    let poff = if bit == 6 {
                        part as u64 - 2
                    } else {
                        part as u64
                    };
                    let ah = madd(b, a, off + row * stride + poff * 16);
                    let v = xsave_load128(b, ah, wseg)?;
                    b.set(sem::zreg_ref(r, part), v);
                }
            }
            Ok(())
        })?;
        let iniz = mask_bit(b, ini, bit);
        b.if_then(iniz, |b| {
            let z: B::V<W128> = b.konst::<W128>(0);
            for r in first..last {
                for part in parts.clone() {
                    b.set(sem::zreg_ref(r, part), z);
                }
            }
            Ok(())
        })?;
    }
    // APX EGPR。bit19 が XSTATE_BV にあれば復元し、なければ
    // RFBM∩XCR0 の成分は 0 に戻す。
    let rapx = mask_bit(b, rst, 19);
    b.if_then(rapx, |b| {
        for i in 0..16u8 {
            let ah = madd(b, a, 0x3c0 + u64::from(i) * 8);
            let v: B::V<W64> = decode::mem_load(b, ah, wseg)?;
            b.set(sem::x_ref(Gpr(16 + i)), v);
        }
        Ok(())
    })?;
    let iapx = mask_bit(b, ini, 19);
    b.if_then(iapx, |b| {
        let z = b.konst::<W64>(0);
        for i in 0..16u8 {
            b.set(sem::x_ref(Gpr(16 + i)), z);
        }
        Ok(())
    })?;
    // PKRU。bit9 が XSTATE_BV にあれば 0xa80 から復元し、
    // なければ RFBM∩XCR0 の成分は初期値 0 に戻す。
    let rpkru = mask_bit(b, rst, 9);
    b.if_then(rpkru, |b| {
        let ah = madd(b, a, 0xa80);
        let v: B::V<W64> = decode::mem_load(b, ah, wseg)?;
        b.set(sem::pkru_ref(), v);
        Ok(())
    })?;
    let ipkru = mask_bit(b, ini, 9);
    b.if_then(ipkru, |b| {
        let z = b.konst::<W64>(0);
        b.set(sem::pkru_ref(), z);
        Ok(())
    })?;
    // AMX。XTILECFG と XTILEDATA は独立した成分として扱うが、
    // 実機では XCR0[18:17] は常に同時に立つ。
    let rtcfg = mask_bit(b, rst, 17);
    b.if_then(rtcfg, |b| {
        for i in 0..8usize {
            let ah = madd(b, a, 0xac0 + i as u64 * 8);
            let v: B::V<W64> = decode::mem_load(b, ah, wseg)?;
            b.set(sem::tilecfg_qref(i), v);
        }
        Ok(())
    })?;
    let itcfg = mask_bit(b, ini, 17);
    b.if_then(itcfg, |b| {
        let z = b.konst::<W64>(0);
        for i in 0..8usize {
            b.set(sem::tilecfg_qref(i), z);
        }
        Ok(())
    })?;
    let rtdata = mask_bit(b, rst, 18);
    b.if_then(rtdata, |b| {
        for i in 0..1024usize {
            let ah = madd(b, a, 0xb00 + i as u64 * 8);
            let v: B::V<W64> = decode::mem_load(b, ah, wseg)?;
            b.set(sem::tmm_qref(i), v);
        }
        Ok(())
    })?;
    let itdata = mask_bit(b, ini, 18);
    b.if_then(itdata, |b| {
        let z = b.konst::<W64>(0);
        for i in 0..1024usize {
            b.set(sem::tmm_qref(i), z);
        }
        Ok(())
    })?;
    // ACE SCALEDATA。初期値は 0 ではなく全バイト 0x7f。
    let rscale = mask_bit(b, rst, 20);
    b.if_then(rscale, |b| {
        for i in 0..16usize {
            let ah = madd(b, a, 0x2b00 + i as u64 * 8);
            let v: B::V<W64> = decode::mem_load(b, ah, wseg)?;
            b.set(sem::scaledata_qref(i), v);
        }
        Ok(())
    })?;
    let iscale = mask_bit(b, ini, 20);
    b.if_then(iscale, |b| {
        let v = b.konst::<W64>(0x7f7f_7f7f_7f7f_7f7f);
        for i in 0..16usize {
            b.set(sem::scaledata_qref(i), v);
        }
        Ok(())
    })?;
    let ropm = mask_bit(b, rst, 5);
    b.if_then(ropm, |b| {
        for i in 0..8u8 {
            let ah = madd(b, a, 0x440 + u64::from(i) * 8);
            let v: B::V<W64> = decode::mem_load(b, ah, wseg)?;
            b.set(sem::kref(i), v);
        }
        Ok(())
    })?;
    let iopm = mask_bit(b, ini, 5);
    b.if_then(iopm, |b| {
        let z = b.konst::<W64>(0);
        for i in 0..8u8 {
            b.set(sem::kref(i), z);
        }
        Ok(())
    })
}
