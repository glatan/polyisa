// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x87 FPU の制御・環境保存復元・BCD 変換命令（`finit`・`fldenv`・`fnsave`・`frstor`・`fbld`・`fbstp` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64};

use super::x87_arith::st_slot;
use crate::decode::{self, Rm};
use crate::sem::{self, Gpr};

/// FFREE。データビットは残し、タグだけ empty にする。
pub fn ffree<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    let slot = st_slot(b, i);
    let empty = b.konst::<W16>(3);
    sem::x87_write_tag(b, slot, empty);
    Ok(())
}

/// FFREEP（DF C0+i）。FFREE に続けてスタックを一つ捨てる。
pub fn ffreep<B: Backend>(b: &mut B, i: u8) -> Flow<B> {
    ffree(b, i)?;
    let top = b.get(sem::top_ref());
    sem::pop_st(b, top)
}

/// FDECSTP/FINCSTP。TOP を -1/+1 する。
pub fn fdecstp<B: Backend>(b: &mut B, inc: bool) -> Flow<B> {
    let top = b.get(sem::top_ref());
    let one = b.konst::<W16>(1);
    let seven = b.konst::<W16>(7);
    let moved = if inc {
        b.add::<W16>(top, one)
    } else {
        b.sub::<W16>(top, one)
    };
    let new_top = b.and::<W16>(moved, seven);
    b.set(sem::top_ref(), new_top);
    Ok(())
}

/// FCLEX/FNCLEX。例外フラグ・SF・ES・B をクリアする。
/// 条件コードと TOP は保持する。
pub fn fclex<B: Backend>(b: &mut B) -> Flow<B> {
    let old = b.get(sem::fsw_ref());
    let keep = b.konst::<W16>(!0x80FFu16);
    let nv = b.and::<W16>(old, keep);
    b.set(sem::fsw_ref(), nv);
    Ok(())
}

/// FINIT。FCW=0x037f、TOP=0、全タグを empty にする。
pub fn finit<B: Backend>(b: &mut B) -> Flow<B> {
    let fcw = b.konst::<W16>(0x037f);
    b.set(sem::fcw_ref(), fcw);
    let z16 = b.konst::<W16>(0);
    b.set(sem::top_ref(), z16);
    b.set(sem::fsw_ref(), z16);
    let empty_tags = b.konst::<W16>(0xffff);
    b.set(sem::ftw_ref(), empty_tags);
    let z64 = b.konst::<W64>(0);
    b.set(sem::fip_ref(), z64);
    b.set(sem::fdp_ref(), z64);
    b.set(sem::fcs_ref(), z16);
    b.set(sem::fds_ref(), z16);
    b.set(sem::fop_ref(), z16);
    Ok(())
}

/// FLDCW m16。
pub fn fldcw_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    if let Rm::Mem { a, wseg } = ea {
        let v: B::V<W16> = decode::mem_load::<B, W16>(b, *a, *wseg)?;
        b.set(sem::fcw_ref(), v);
    }
    Ok(())
}

/// FNSTCW m16。
pub fn fnstcw_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    if let Rm::Mem { a, wseg } = ea {
        let v: B::V<W16> = b.get(sem::fcw_ref());
        decode::mem_store::<B, W16>(b, *a, *wseg, v)?;
    }
    Ok(())
}

/// 環境イメージ内の 16 ビット値を書く。
fn env_st16<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    off: u64,
    v: B::V<W16>,
) -> Flow<B> {
    let k = b.konst::<W64>(off);
    let ad = b.add::<W64>(a, k);
    decode::mem_store::<B, W16>(b, ad, wseg, v)
}

/// 環境イメージ内の 16 ビット値を読む。
fn env_ld16<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    off: u64,
) -> Result<B::V<W16>, B::Exit> {
    let k = b.konst::<W64>(off);
    let ad = b.add::<W64>(a, k);
    decode::mem_load::<B, W16>(b, ad, wseg)
}

/// 16 ビット保護モード形式（Figure 8-11）を書く。FOP はこの形式に無い。
fn x87_env_store_prot16<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
) -> Flow<B> {
    let fcw: B::V<W16> = b.get(sem::fcw_ref());
    env_st16(b, a, wseg, 0, fcw)?;
    let fsw: B::V<W16> = b.get(sem::fsw_ref());
    let top = b.get(sem::top_ref());
    let seven = b.konst::<W16>(7);
    let t3 = b.and::<W16>(top, seven);
    let sh = b.konst::<W16>(11);
    let tbits = b.shl::<W16>(t3, sh);
    let fswv = b.or::<W16>(fsw, tbits);
    env_st16(b, a, wseg, 2, fswv)?;
    let ftw: B::V<W16> = b.get(sem::ftw_ref());
    env_st16(b, a, wseg, 4, ftw)?;
    let fip64: B::V<W64> = b.get(sem::fip_ref());
    let fip: B::V<W16> = b.trunc::<W64, W16>(fip64);
    env_st16(b, a, wseg, 6, fip)?;
    let fcs: B::V<W16> = b.get(sem::fcs_ref());
    env_st16(b, a, wseg, 8, fcs)?;
    let fdp64: B::V<W64> = b.get(sem::fdp_ref());
    let fdp: B::V<W16> = b.trunc::<W64, W16>(fdp64);
    env_st16(b, a, wseg, 10, fdp)?;
    let fds: B::V<W16> = b.get(sem::fds_ref());
    env_st16(b, a, wseg, 12, fds)
}

/// 16 ビット保護モード形式を読む。FOP は形式に無いので 0 にする。
fn x87_env_load_prot16<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
) -> Flow<B> {
    let fcw = env_ld16(b, a, wseg, 0)?;
    b.set(sem::fcw_ref(), fcw);
    let fsw = env_ld16(b, a, wseg, 2)?;
    let sh = b.konst::<W16>(11);
    let t = b.shr_l::<W16>(fsw, sh);
    let seven = b.konst::<W16>(7);
    let top = b.and::<W16>(t, seven);
    let keep = b.konst::<W16>(!0x3800u16);
    let fsw_n = b.and::<W16>(fsw, keep);
    b.set(sem::fsw_ref(), fsw_n);
    b.set(sem::top_ref(), top);
    let ftw = env_ld16(b, a, wseg, 4)?;
    b.set(sem::ftw_ref(), ftw);
    let fip = env_ld16(b, a, wseg, 6)?;
    let fip64 = b.zext::<W16, W64>(fip);
    b.set(sem::fip_ref(), fip64);
    let fcs = env_ld16(b, a, wseg, 8)?;
    b.set(sem::fcs_ref(), fcs);
    let fdp = env_ld16(b, a, wseg, 10)?;
    let fdp64 = b.zext::<W16, W64>(fdp);
    b.set(sem::fdp_ref(), fdp64);
    let fds = env_ld16(b, a, wseg, 12)?;
    b.set(sem::fds_ref(), fds);
    let z16 = b.konst::<W16>(0);
    b.set(sem::fop_ref(), z16);
    Ok(())
}

/// real-address mode 32-bit format（Figure 8-10）を書く。
/// 図の上位 4 ビットは 0 で、FIP/FDP の上位側は 12 ビットだけを保持する。
fn x87_env_store_real32<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
) -> Flow<B> {
    let z16 = b.konst::<W16>(0);
    let fcw: B::V<W16> = b.get(sem::fcw_ref());
    env_st16(b, a, wseg, 0, fcw)?;
    env_st16(b, a, wseg, 2, z16)?;
    let fsw: B::V<W16> = b.get(sem::fsw_ref());
    let top = b.get(sem::top_ref());
    let seven = b.konst::<W16>(7);
    let t3 = b.and::<W16>(top, seven);
    let sh11 = b.konst::<W16>(11);
    let tbits = b.shl::<W16>(t3, sh11);
    let fswv = b.or::<W16>(fsw, tbits);
    env_st16(b, a, wseg, 4, fswv)?;
    env_st16(b, a, wseg, 6, z16)?;
    let ftw: B::V<W16> = b.get(sem::ftw_ref());
    env_st16(b, a, wseg, 8, ftw)?;
    env_st16(b, a, wseg, 10, z16)?;
    let fip64: B::V<W64> = b.get(sem::fip_ref());
    let fip32: B::V<W32> = b.trunc::<W64, W32>(fip64);
    let fipl: B::V<W16> = b.trunc::<W32, W16>(fip32);
    env_st16(b, a, wseg, 12, fipl)?;
    env_st16(b, a, wseg, 14, z16)?;
    let fop: B::V<W16> = b.get(sem::fop_ref());
    let opmask = b.konst::<W16>(0x7ff);
    let fop11 = b.and::<W16>(fop, opmask);
    // +16 dword の bits27:12 に FIP[31:16] が連続して入る。
    // したがって +16 は FIP[19:16]<<12|FOP、+18 は FIP[31:20]。
    let sh16w = b.konst::<W32>(16);
    let fiph32 = b.shr_l::<W32>(fip32, sh16w);
    let maskfw = b.konst::<W32>(0xf);
    let fipln = b.and::<W32>(fiph32, maskfw);
    let sh12w32 = b.konst::<W32>(12);
    let fipln_pos = b.shl::<W32>(fipln, sh12w32);
    let fop32 = b.zext::<W16, W32>(fop11);
    let lowmix = b.or::<W32>(fipln_pos, fop32);
    let lowmix16: B::V<W16> = b.trunc::<W32, W16>(lowmix);
    env_st16(b, a, wseg, 16, lowmix16)?;
    let sh20w = b.konst::<W32>(20);
    let fiph32 = b.shr_l::<W32>(fip32, sh20w);
    let mask12w = b.konst::<W32>(0xfff);
    let fiph12 = b.and::<W32>(fiph32, mask12w);
    let fiph: B::V<W16> = b.trunc::<W32, W16>(fiph12);
    env_st16(b, a, wseg, 18, fiph)?;
    let fdp64: B::V<W64> = b.get(sem::fdp_ref());
    let fdp32: B::V<W32> = b.trunc::<W64, W32>(fdp64);
    let fdpl: B::V<W16> = b.trunc::<W32, W16>(fdp32);
    env_st16(b, a, wseg, 20, fdpl)?;
    env_st16(b, a, wseg, 22, z16)?;
    let fdph32 = b.shr_l::<W32>(fdp32, sh16w);
    let fdpln = b.and::<W32>(fdph32, maskfw);
    let fdpln_pos = b.shl::<W32>(fdpln, sh12w32);
    let fdplow16: B::V<W16> = b.trunc::<W32, W16>(fdpln_pos);
    env_st16(b, a, wseg, 24, fdplow16)?;
    let fdph32 = b.shr_l::<W32>(fdp32, sh20w);
    let fdph12 = b.and::<W32>(fdph32, mask12w);
    let fdph: B::V<W16> = b.trunc::<W32, W16>(fdph12);
    env_st16(b, a, wseg, 26, fdph)
}

/// real-address mode 32-bit format を読む。selector は real mode なので clear。
fn x87_env_load_real32<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
) -> Flow<B> {
    let fcw = env_ld16(b, a, wseg, 0)?;
    b.set(sem::fcw_ref(), fcw);
    let fsw = env_ld16(b, a, wseg, 4)?;
    let sh = b.konst::<W16>(11);
    let t = b.shr_l::<W16>(fsw, sh);
    let seven = b.konst::<W16>(7);
    let top = b.and::<W16>(t, seven);
    let keep = b.konst::<W16>(!0x3800u16);
    let fsw_n = b.and::<W16>(fsw, keep);
    b.set(sem::fsw_ref(), fsw_n);
    b.set(sem::top_ref(), top);
    let ftw = env_ld16(b, a, wseg, 8)?;
    b.set(sem::ftw_ref(), ftw);
    let lo16 = env_ld16(b, a, wseg, 12)?;
    let hi16 = env_ld16(b, a, wseg, 18)?;
    let lo32 = b.zext::<W16, W32>(lo16);
    let hi32 = b.zext::<W16, W32>(hi16);
    let sh16 = b.konst::<W32>(16);
    let mix = env_ld16(b, a, wseg, 16)?;
    let mix32 = b.zext::<W16, W32>(mix);
    let sh12 = b.konst::<W32>(12);
    let ip_ln0 = b.shr_l::<W32>(mix32, sh12);
    let mask4 = b.konst::<W32>(0xf);
    let ip_ln = b.and::<W32>(ip_ln0, mask4);
    let ip_ln_pos = b.shl::<W32>(ip_ln, sh16);
    let mask12 = b.konst::<W32>(0xfff);
    let ip_hi12 = b.and::<W32>(hi32, mask12);
    let sh20 = b.konst::<W32>(20);
    let ip_hi_pos = b.shl::<W32>(ip_hi12, sh20);
    let fip_lo = b.or::<W32>(lo32, ip_ln_pos);
    let fip32 = b.or::<W32>(fip_lo, ip_hi_pos);
    let fip64 = b.zext::<W32, W64>(fip32);
    b.set(sem::fip_ref(), fip64);
    let fop = env_ld16(b, a, wseg, 16)?;
    let opmask = b.konst::<W16>(0x7ff);
    let fop11 = b.and::<W16>(fop, opmask);
    b.set(sem::fop_ref(), fop11);
    let dlo16 = env_ld16(b, a, wseg, 20)?;
    let dhi16 = env_ld16(b, a, wseg, 26)?;
    let dlo32 = b.zext::<W16, W32>(dlo16);
    let dhi32 = b.zext::<W16, W32>(dhi16);
    let dmix = env_ld16(b, a, wseg, 24)?;
    let dmix32 = b.zext::<W16, W32>(dmix);
    let dp_ln0 = b.shr_l::<W32>(dmix32, sh12);
    let dp_ln = b.and::<W32>(dp_ln0, mask4);
    let dp_ln_pos = b.shl::<W32>(dp_ln, sh16);
    let dp_hi12 = b.and::<W32>(dhi32, mask12);
    let dp_hi_pos = b.shl::<W32>(dp_hi12, sh20);
    let fdp_lo = b.or::<W32>(dlo32, dp_ln_pos);
    let fdp32 = b.or::<W32>(fdp_lo, dp_hi_pos);
    let fdp64 = b.zext::<W32, W64>(fdp32);
    b.set(sem::fdp_ref(), fdp64);
    let z16 = b.konst::<W16>(0);
    b.set(sem::fcs_ref(), z16);
    b.set(sem::fds_ref(), z16);
    Ok(())
}

/// real-address mode 16-bit format（Figure 8-12）を書く。
fn x87_env_store_real16<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
) -> Flow<B> {
    let fcw: B::V<W16> = b.get(sem::fcw_ref());
    env_st16(b, a, wseg, 0, fcw)?;
    let fsw: B::V<W16> = b.get(sem::fsw_ref());
    let top = b.get(sem::top_ref());
    let seven = b.konst::<W16>(7);
    let t3 = b.and::<W16>(top, seven);
    let sh11 = b.konst::<W16>(11);
    let tbits = b.shl::<W16>(t3, sh11);
    let fswv = b.or::<W16>(fsw, tbits);
    env_st16(b, a, wseg, 2, fswv)?;
    let ftw: B::V<W16> = b.get(sem::ftw_ref());
    env_st16(b, a, wseg, 4, ftw)?;
    let fip64: B::V<W64> = b.get(sem::fip_ref());
    let fip32: B::V<W32> = b.trunc::<W64, W32>(fip64);
    let fipl: B::V<W16> = b.trunc::<W32, W16>(fip32);
    env_st16(b, a, wseg, 6, fipl)?;
    let sh16w = b.konst::<W32>(16);
    let fiph = b.shr_l::<W32>(fip32, sh16w);
    let mask4w = b.konst::<W32>(0xf);
    let fiph4 = b.and::<W32>(fiph, mask4w);
    let sh12w = b.konst::<W32>(12);
    let fiph_pos = b.shl::<W32>(fiph4, sh12w);
    let fop: B::V<W16> = b.get(sem::fop_ref());
    let fop32 = b.zext::<W16, W32>(fop);
    let maskop = b.konst::<W32>(0x7ff);
    let fop11 = b.and::<W32>(fop32, maskop);
    let mixed = b.or::<W32>(fiph_pos, fop11);
    let mixed16: B::V<W16> = b.trunc::<W32, W16>(mixed);
    env_st16(b, a, wseg, 8, mixed16)?;
    let fdp64: B::V<W64> = b.get(sem::fdp_ref());
    let fdp32: B::V<W32> = b.trunc::<W64, W32>(fdp64);
    let fdpl: B::V<W16> = b.trunc::<W32, W16>(fdp32);
    env_st16(b, a, wseg, 10, fdpl)?;
    let fdph = b.shr_l::<W32>(fdp32, sh16w);
    let fdph4 = b.and::<W32>(fdph, mask4w);
    let fdph_pos = b.shl::<W32>(fdph4, sh12w);
    let fdph16: B::V<W16> = b.trunc::<W32, W16>(fdph_pos);
    env_st16(b, a, wseg, 12, fdph16)
}

/// real-address mode 16-bit format を読む。selector は real mode なので clear。
fn x87_env_load_real16<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
) -> Flow<B> {
    let fcw = env_ld16(b, a, wseg, 0)?;
    b.set(sem::fcw_ref(), fcw);
    let fsw = env_ld16(b, a, wseg, 2)?;
    let sh = b.konst::<W16>(11);
    let t = b.shr_l::<W16>(fsw, sh);
    let seven = b.konst::<W16>(7);
    let top = b.and::<W16>(t, seven);
    let keep = b.konst::<W16>(!0x3800u16);
    let fsw_n = b.and::<W16>(fsw, keep);
    b.set(sem::fsw_ref(), fsw_n);
    b.set(sem::top_ref(), top);
    let ftw = env_ld16(b, a, wseg, 4)?;
    b.set(sem::ftw_ref(), ftw);
    let lo = env_ld16(b, a, wseg, 6)?;
    let mixed = env_ld16(b, a, wseg, 8)?;
    let lo32 = b.zext::<W16, W32>(lo);
    let mixed32 = b.zext::<W16, W32>(mixed);
    let sh12 = b.konst::<W32>(12);
    let hi_nib0 = b.shr_l::<W32>(mixed32, sh12);
    let mask4 = b.konst::<W32>(0xf);
    let hi_nib = b.and::<W32>(hi_nib0, mask4);
    let sh16 = b.konst::<W32>(16);
    let hi20 = b.shl::<W32>(hi_nib, sh16);
    let fip32 = b.or::<W32>(lo32, hi20);
    let fip64 = b.zext::<W32, W64>(fip32);
    b.set(sem::fip_ref(), fip64);
    let opmask = b.konst::<W16>(0x7ff);
    let fop = b.and::<W16>(mixed, opmask);
    b.set(sem::fop_ref(), fop);
    let dlo = env_ld16(b, a, wseg, 10)?;
    let dhi = env_ld16(b, a, wseg, 12)?;
    let dlo32 = b.zext::<W16, W32>(dlo);
    let dhi32 = b.zext::<W16, W32>(dhi);
    let dhi_nib0 = b.shr_l::<W32>(dhi32, sh12);
    let dhi_nib = b.and::<W32>(dhi_nib0, mask4);
    let dhi20 = b.shl::<W32>(dhi_nib, sh16);
    let fdp32 = b.or::<W32>(dlo32, dhi20);
    let fdp64 = b.zext::<W32, W64>(fdp32);
    b.set(sem::fdp_ref(), fdp64);
    let z16 = b.konst::<W16>(0);
    b.set(sem::fcs_ref(), z16);
    b.set(sem::fds_ref(), z16);
    Ok(())
}

/// 環境形式を選んで書く。戻り値の size は後続 ST image の開始 offset。
fn x87_env_store<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    mode: u8,
    osize: u8,
) -> Result<u64, B::Exit> {
    if mode == 16 {
        if osize == 16 {
            x87_env_store_real16(b, a, wseg)?;
            Ok(14)
        } else {
            x87_env_store_real32(b, a, wseg)?;
            Ok(28)
        }
    } else if osize == 16 {
        x87_env_store_prot16(b, a, wseg)?;
        Ok(14)
    } else {
        x87_env_store_prot32(b, a, wseg)?;
        Ok(28)
    }
}

/// 環境形式を選んで読む。戻り値の size は後続 ST image の開始 offset。
fn x87_env_load<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
    mode: u8,
    osize: u8,
) -> Result<u64, B::Exit> {
    if mode == 16 {
        if osize == 16 {
            x87_env_load_real16(b, a, wseg)?;
            Ok(14)
        } else {
            x87_env_load_real32(b, a, wseg)?;
            Ok(28)
        }
    } else if osize == 16 {
        x87_env_load_prot16(b, a, wseg)?;
        Ok(14)
    } else {
        x87_env_load_prot32(b, a, wseg)?;
        Ok(28)
    }
}

/// FNSAVE/FNSTENV 共通の環境 28 バイト書き込み。
/// 32 ビット保護モード形式。/// FNSAVE/FNSTENV 共通の環境 28 バイト書き込み。
/// 32 ビット保護モード形式。各 32 ビット語の下位に FCW/FSW/FTW を置き、
/// 上位は 0。FIP/FCS/FOP/FDP/FDS は追跡未実装なので 0 を書く。
fn x87_env_store_prot32<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
) -> Flow<B> {
    let fcw: B::V<W16> = b.get(sem::fcw_ref());
    decode::mem_store::<B, W16>(b, a, wseg, fcw)?;
    let z16 = b.konst::<W16>(0);
    let a2 = b.konst::<W64>(2);
    let aw = b.add::<W64>(a, a2);
    decode::mem_store::<B, W16>(b, aw, wseg, z16)?;
    let fsw: B::V<W16> = b.get(sem::fsw_ref());
    let top = b.get(sem::top_ref());
    let seven = b.konst::<W16>(7);
    let t3 = b.and::<W16>(top, seven);
    let sh = b.konst::<W16>(11);
    let tbits = b.shl::<W16>(t3, sh);
    let fswv = b.or::<W16>(fsw, tbits);
    let a4 = b.konst::<W64>(4);
    let afs = b.add::<W64>(a, a4);
    decode::mem_store::<B, W16>(b, afs, wseg, fswv)?;
    let a6 = b.konst::<W64>(6);
    let aw = b.add::<W64>(a, a6);
    decode::mem_store::<B, W16>(b, aw, wseg, z16)?;
    let ftag: B::V<W16> = b.get(sem::ftw_ref());
    let a8 = b.konst::<W64>(8);
    let aft = b.add::<W64>(a, a8);
    decode::mem_store::<B, W16>(b, aft, wseg, ftag)?;
    let a10 = b.konst::<W64>(10);
    let aw = b.add::<W64>(a, a10);
    decode::mem_store::<B, W16>(b, aw, wseg, z16)?;
    let a12 = b.konst::<W64>(12);
    let aw = b.add::<W64>(a, a12);
    let fip: B::V<W64> = b.get(sem::fip_ref());
    let fip32: B::V<W32> = b.trunc::<W64, W32>(fip);
    decode::mem_store::<B, W32>(b, aw, wseg, fip32)?;
    let a16 = b.konst::<W64>(16);
    let aw = b.add::<W64>(a, a16);
    let fcs: B::V<W16> = b.get(sem::fcs_ref());
    decode::mem_store::<B, W16>(b, aw, wseg, fcs)?;
    let a18 = b.konst::<W64>(18);
    let aw = b.add::<W64>(a, a18);
    let fop: B::V<W16> = b.get(sem::fop_ref());
    let opmask = b.konst::<W16>(0x7ff);
    let fop11 = b.and::<W16>(fop, opmask);
    decode::mem_store::<B, W16>(b, aw, wseg, fop11)?;
    let a20 = b.konst::<W64>(20);
    let aw = b.add::<W64>(a, a20);
    let fdp: B::V<W64> = b.get(sem::fdp_ref());
    let fdp32: B::V<W32> = b.trunc::<W64, W32>(fdp);
    decode::mem_store::<B, W32>(b, aw, wseg, fdp32)?;
    let a24 = b.konst::<W64>(24);
    let aw = b.add::<W64>(a, a24);
    let fds: B::V<W16> = b.get(sem::fds_ref());
    decode::mem_store::<B, W16>(b, aw, wseg, fds)?;
    let a26 = b.konst::<W64>(26);
    let aw = b.add::<W64>(a, a26);
    decode::mem_store::<B, W16>(b, aw, wseg, z16)?;
    Ok(())
}

/// FRSTOR/FLDENV 共通の環境読み出し。32 ビット保護モード形式の
/// FCW・FSW（C ビット+TOP）・FTW を戻す。FRSTOR 側はこの FTW の
/// empty/non-empty だけを使い、非空タグをデータから再計算する。
fn x87_env_load_prot32<B: Backend>(
    b: &mut B,
    a: B::V<W64>,
    wseg: Option<(u64, B::V<W64>)>,
) -> Flow<B> {
    let fcw = decode::mem_load::<B, W16>(b, a, wseg)?;
    b.set(sem::fcw_ref(), fcw);
    let a4 = b.konst::<W64>(4);
    let afs = b.add::<W64>(a, a4);
    let fsw = decode::mem_load::<B, W16>(b, afs, wseg)?;
    let sh = b.konst::<W16>(11);
    let t = b.shr_l::<W16>(fsw, sh);
    let seven = b.konst::<W16>(7);
    let top = b.and::<W16>(t, seven);
    // TOP は専用の top 状態が持つ。fsw からは TOP ビットを除いて格納する。
    let keep = b.konst::<W16>(!0x3800u16);
    let fsw_n = b.and::<W16>(fsw, keep);
    b.set(sem::fsw_ref(), fsw_n);
    b.set(sem::top_ref(), top);
    let a8 = b.konst::<W64>(8);
    let aft = b.add::<W64>(a, a8);
    let ftw = decode::mem_load::<B, W16>(b, aft, wseg)?;
    b.set(sem::ftw_ref(), ftw);
    let a12 = b.konst::<W64>(12);
    let aw = b.add::<W64>(a, a12);
    let fip32: B::V<W32> = decode::mem_load::<B, W32>(b, aw, wseg)?;
    let fip = b.zext::<W32, W64>(fip32);
    b.set(sem::fip_ref(), fip);
    let a16 = b.konst::<W64>(16);
    let aw = b.add::<W64>(a, a16);
    let fcs = decode::mem_load::<B, W16>(b, aw, wseg)?;
    b.set(sem::fcs_ref(), fcs);
    let a18 = b.konst::<W64>(18);
    let aw = b.add::<W64>(a, a18);
    let fop = decode::mem_load::<B, W16>(b, aw, wseg)?;
    let opmask = b.konst::<W16>(0x7ff);
    let fop11 = b.and::<W16>(fop, opmask);
    b.set(sem::fop_ref(), fop11);
    let a20 = b.konst::<W64>(20);
    let aw = b.add::<W64>(a, a20);
    let fdp32: B::V<W32> = decode::mem_load::<B, W32>(b, aw, wseg)?;
    let fdp = b.zext::<W32, W64>(fdp32);
    b.set(sem::fdp_ref(), fdp);
    let a24 = b.konst::<W64>(24);
    let aw = b.add::<W64>(a, a24);
    let fds = decode::mem_load::<B, W16>(b, aw, wseg)?;
    b.set(sem::fds_ref(), fds);
    Ok(())
}

/// FTW image の empty/non-empty を保ち、非空スロットの
/// valid/zero/special を現在のデータビットから再計算する。
fn x87_recompute_tags_from_data<B: Backend>(b: &mut B) {
    for i in 0..8u16 {
        let slot = b.konst::<W16>(i);
        let image_tag = sem::x87_read_tag(b, slot);
        let empty_tag = b.konst::<W16>(3);
        let is_empty = b.cmp::<W16>(Cmp::Eq, image_tag, empty_tag);
        let (sig, exp) = sem::read_st(b, slot);
        let value_tag = sem::x87_tag_from_value(b, sig, exp);
        let tag = b.select::<W16>(is_empty, empty_tag, value_tag);
        sem::x87_write_tag(b, slot, tag);
    }
}

/// FLDENV m14/28byte。現在の mode/osize に応じた環境形式を読み戻す。
pub fn fldenv_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8, osize: u8) -> Flow<B> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    x87_env_load(b, *a, *wseg, mode, osize)?;
    x87_recompute_tags_from_data(b);
    Ok(())
}

/// FNSTENV m14/28byte。環境を書き出し、全浮動小数点例外をマスクする（FCW|=0x3f）。
pub fn fnstenv_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8, osize: u8) -> Flow<B> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    let a = *a;
    x87_env_store(b, a, *wseg, mode, osize)?;
    let fcw: B::V<W16> = b.get(sem::fcw_ref());
    let mask = b.konst::<W16>(0x3f);
    let m = b.or::<W16>(fcw, mask);
    b.set(sem::fcw_ref(), m);
    Ok(())
}

/// FNSTSW m16。fsw の C ビットに TOP を合成して書き込む。
pub fn fnstsw_m16<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let fsw: B::V<W16> = b.get(sem::fsw_ref());
    let top = b.get(sem::top_ref());
    let seven = b.konst::<W16>(7);
    let t3 = b.and::<W16>(top, seven);
    let sh = b.konst::<W16>(11);
    let tbits = b.shl::<W16>(t3, sh);
    let v = b.or::<W16>(fsw, tbits);
    decode::wr16(b, ea, v)
}

/// FNSAVE m94/108byte。14/28 バイトの環境 + 8×10 バイトの ST を書き、
/// 書き終わると FPU を初期化する（FCW=0x037F、スタックは空）。
pub fn fnsave_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8, osize: u8) -> Flow<B> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    let a = *a;
    let env_size = x87_env_store(b, a, *wseg, mode, osize)?;
    // ST レジスタ: 論理順（ST(0) から）で sig(8B)+exp(2B)。
    let top = b.get(sem::top_ref());
    let seven = b.konst::<W16>(7);
    let a28 = b.konst::<W64>(env_size);
    for i in 0..8u32 {
        let ii = b.konst::<W16>(i as u16);
        let summed = b.add::<W16>(top, ii);
        let slot = b.and::<W16>(summed, seven);
        let (sig, exp) = sem::read_st(b, slot);
        let off = b.konst::<W64>(u64::from(i) * 10);
        let base = b.add::<W64>(a, a28);
        let addr = b.add::<W64>(base, off);
        decode::mem_store::<B, W64>(b, addr, *wseg, sig)?;
        let off8 = b.konst::<W64>(u64::from(i) * 10 + 8);
        let addr8 = b.add::<W64>(base, off8);
        decode::mem_store::<B, W16>(b, addr8, *wseg, exp)?;
    }
    // 初期化: FCW=0x037F、FSW/TOP=0、レジスタは空。
    let kcw = b.konst::<W16>(0x037F);
    b.set(sem::fcw_ref(), kcw);
    let z16 = b.konst::<W16>(0);
    b.set(sem::fsw_ref(), z16);
    b.set(sem::top_ref(), z16);
    let empty_tags = b.konst::<W16>(0xffff);
    b.set(sem::ftw_ref(), empty_tags);
    let z64 = b.konst::<W64>(0);
    b.set(sem::fip_ref(), z64);
    b.set(sem::fdp_ref(), z64);
    b.set(sem::fcs_ref(), z16);
    b.set(sem::fds_ref(), z16);
    b.set(sem::fop_ref(), z16);
    Ok(())
}

/// FRSTOR m94/108byte。FSAVE/FNSAVE が書いた形式から環境と ST を戻す。
/// FSW から TOP を `top` へ、C ビットを `fsw` へ反映する。
pub fn frstor_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8, osize: u8) -> Flow<B> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    let a = *a;
    let env_size = x87_env_load(b, a, *wseg, mode, osize)?;
    let top = b.get(sem::top_ref());
    let seven = b.konst::<W16>(7);
    let a28 = b.konst::<W64>(env_size);
    for i in 0..8u32 {
        let off = b.konst::<W64>(u64::from(i) * 10);
        let base = b.add::<W64>(a, a28);
        let addr = b.add::<W64>(base, off);
        let sig = decode::mem_load::<B, W64>(b, addr, *wseg)?;
        let off8 = b.konst::<W64>(u64::from(i) * 10 + 8);
        let addr8 = b.add::<W64>(base, off8);
        let exp = decode::mem_load::<B, W16>(b, addr8, *wseg)?;
        // 論理 ST(i) は物理スロット (top+i)&7。
        let ii = b.konst::<W16>(i as u16);
        let summed = b.add::<W16>(top, ii);
        let slot = b.and::<W16>(summed, seven);
        sem::write_st_data(b, slot, sig, exp);
        let image_tag = sem::x87_read_tag(b, slot);
        let empty_tag = b.konst::<W16>(3);
        let is_empty = b.cmp::<W16>(Cmp::Eq, image_tag, empty_tag);
        let value_tag = sem::x87_tag_from_value(b, sig, exp);
        let tag = b.select::<W16>(is_empty, empty_tag, value_tag);
        sem::x87_write_tag(b, slot, tag);
    }
    Ok(())
}

/// FBLD m80。9 バイトのパック十進 18 桁 + 符号バイトを読み、
/// 整数として拡張精度に変換して積む。符号付き 0 は -0.0 になる。
/// 数字でないニブルは値としてそのまま扱う（SDM の規定する無効動作は未対応）。
pub fn fbld_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>) -> Flow<B> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    let a = *a;
    // m80 の 10 バイトアクセスも実モードの 64K 折り返し・限界検査の
    // 対象（他のメモリ形と同じ規則。SST 80286 には m80 の境界テストが
    // ない）。
    let woff = decode::wseg_off(b, a, *wseg);
    if let (Some((seg, _)), Some((off, _))) = (*wseg, woff) {
        decode::seg_limit_chk_n(b, off, seg, 10)?;
    }
    let mut acc = b.konst::<W64>(0);
    let mut mul = b.konst::<W64>(1);
    let ten = b.konst::<W64>(10);
    let m0f = b.konst::<W8>(0x0F);
    let s4 = b.konst::<W8>(4);
    for i in 0..18u64 {
        let addr = decode::wseg_byte_addr(b, a, woff, i / 2);
        let byte = b.load::<W8>(addr, sem::DATA_READ)?;
        let nib = if i % 2 == 0 {
            b.and::<W8>(byte, m0f)
        } else {
            b.shr_l::<W8>(byte, s4)
        };
        let nib64 = b.zext::<W8, W64>(nib);
        let term = b.mul::<W64>(nib64, mul);
        acc = b.add::<W64>(acc, term);
        mul = b.mul::<W64>(mul, ten);
    }
    let addr9 = decode::wseg_byte_addr(b, a, woff, 9);
    let sbyte = b.load::<W8>(addr9, sem::DATA_READ)?;
    let s80 = b.konst::<W8>(0x80);
    let sbits = b.and::<W8>(sbyte, s80);
    let is_neg = b.cmp::<W8>(Cmp::Eq, sbits, s80);
    let zero = b.konst::<W64>(0);
    let negv = b.sub::<W64>(zero, acc);
    let v = b.select::<W64>(is_neg, negv, acc);
    let (sig, exp0) = sem::i64_to_ext(b, v);
    // i64_to_ext は -0 を作れないので、負の 0 には符号ビットを足す。
    let kb = b.konst::<W16>(0x8000);
    let k0 = b.konst::<W16>(0);
    let sbit = b.select::<W16>(is_neg, kb, k0);
    let exp = b.or::<W16>(exp0, sbit);
    sem::push_ext(b, sig, exp)
}

/// FBSTP m80。ST(0) を FCW の丸めで整数にしてパック十進へ書き、pop する。
/// 18 桁に入らない値・非数は不定（全バイト 0xFF）を書く。
pub fn fbstp_m<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>) -> Flow<B> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    let a = *a;
    // fbld_m と同じ m80 の折り返し・限界規則。検査は書き込みに先行する。
    let woff = decode::wseg_off(b, a, *wseg);
    if let (Some((seg, _)), Some((off, _))) = (*wseg, woff) {
        decode::seg_limit_chk_n(b, off, seg, 10)?;
    }
    let top = b.get(sem::top_ref());
    let (sig, exp, fault) = sem::read_st_source(b, top);
    let commit = sem::x87_commit_after_fault(b, fault);
    // fist と同じく occ 形で例外発生を拾う。inexact は PE、
    // NaN/Inf/int64 範囲外と 18 桁に収まらない値は IE。
    let (v, inexact, bad64) = sem::f80_to_i64_occ(b, sig, exp);
    let lim = b.konst::<W64>(1_000_000_000_000_000_000);
    let nlim = b.konst::<W64>(1_000_000_000_000_000_000u64.wrapping_neg());
    let pos_big = b.cmp::<W64>(Cmp::GeS, v, lim);
    let neg_big = b.cmp::<W64>(Cmp::LeS, v, nlim);
    let width_bad = sem::bit_or(b, pos_big, neg_big);
    let invalid = sem::bit_or(b, bad64, width_bad);
    sem::x87_exception_flag(b, invalid, 1);
    sem::x87_exception_flag(b, inexact, 1 << 5);
    // denormal 入力の DE。fist と同じ判定。
    let z64 = b.konst::<W64>(0);
    let exp64 = b.zext::<W16, W64>(exp);
    let mask15 = b.konst::<W64>(0x7fff);
    let ea = b.and::<W64>(exp64, mask15);
    let exp_zero = b.cmp::<W64>(Cmp::Eq, ea, z64);
    let sig_nz = b.cmp::<W64>(Cmp::Ne, sig, z64);
    let denormal = sem::bit_and(b, exp_zero, sig_nz);
    sem::x87_exception_flag(b, denormal, 1 << 1);
    let is_indef = sem::bit_or(b, invalid, fault);
    let s15 = b.konst::<W64>(15);
    let sgn = b.shr_l::<W64>(exp64, s15);
    let one = b.konst::<W64>(1);
    let neg = b.cmp::<W64>(Cmp::Eq, sgn, one);
    let zero = z64;
    let negv = b.sub::<W64>(zero, v);
    let mag = b.select::<W64>(neg, negv, v);
    let ten = b.konst::<W64>(10);
    let s4 = b.konst::<W64>(4);
    let ff8 = b.konst::<W8>(0xFF);
    let mut m = mag;
    // unmasked invalid では store/pop を抑止する。masked なら
    // indefinite を書いて pop する（fist と同じ規則）。
    let ie_masked = sem::x87_ie_masked(b);
    let no_invalid = sem::bit_not(b, invalid);
    let write_ok = sem::bit_or(b, no_invalid, ie_masked);
    let do_write = sem::bit_and(b, commit, write_ok);
    b.if_then(do_write, |b| {
        for i in 0..9u64 {
            let addr = decode::wseg_byte_addr(b, a, woff, i);
            let d0 = b.urem::<W64>(m, ten);
            let m1 = b.udiv::<W64>(m, ten);
            let d1 = b.urem::<W64>(m1, ten);
            let m2 = b.udiv::<W64>(m1, ten);
            let d1s = b.shl::<W64>(d1, s4);
            let pair = b.or::<W64>(d0, d1s);
            let pair8: B::V<W8> = b.trunc::<W64, W8>(pair);
            let indef_digit = if i == 7 {
                b.konst::<W8>(0xC0)
            } else if i == 8 {
                b.konst::<W8>(0xFF)
            } else {
                b.konst::<W8>(0)
            };
            let byte = b.select::<W8>(is_indef, indef_digit, pair8);
            b.store::<W8>(addr, byte, sem::DATA_WRITE)?;
            m = m2;
        }
        let addr9 = decode::wseg_byte_addr(b, a, woff, 9);
        let s8 = b.konst::<W8>(0x80);
        let z8 = b.konst::<W8>(0);
        let sval = b.select::<W8>(neg, s8, z8);
        let sbyte = b.select::<W8>(is_indef, ff8, sval);
        b.store::<W8>(addr9, sbyte, sem::DATA_WRITE)?;
        sem::pop_st(b, top)
    })
}

/// FNSTSW AX（DF E0）。fsw に TOP を合成して AX へ書く。
pub fn fnstsw_ax<B: Backend>(b: &mut B) {
    let fsw: B::V<W16> = b.get(sem::fsw_ref());
    let top = b.get(sem::top_ref());
    let seven = b.konst::<W16>(7);
    let t3 = b.and::<W16>(top, seven);
    let sh = b.konst::<W16>(11);
    let tbits = b.shl::<W16>(t3, sh);
    let v = b.or::<W16>(fsw, tbits);
    decode::gwr16(b, Gpr(0), v);
}
