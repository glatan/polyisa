// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! AMX タイル命令および ACE 行列演算・FP8/FP4 量子化の具体実行である。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_guest_x86::sem;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::{Backend, ExceptionKind};

/// ZMM レジスタの 64 バイトを読む。ACE の BSR 転送は常に
/// 512 ビット幅固定。
pub(super) fn zget64(env: &mut BareEnv, r: u8) -> [u8; 64] {
    let mut v = [0u8; 64];
    for p in 0..4usize {
        v[p * 16..p * 16 + 16].copy_from_slice(&env.backend.get(sem::zreg_ref(r, p)).to_le_bytes());
    }
    v
}

/// ZMM レジスタの 64 バイトを書く。
pub(super) fn zput64(env: &mut BareEnv, r: u8, v: &[u8; 64]) {
    for p in 0..4usize {
        env.backend.set(
            sem::zreg_ref(r, p),
            u128::from_le_bytes(v[p * 16..p * 16 + 16].try_into().unwrap()),
        );
    }
}

/// EVEX r/m 被演算子を 64 バイトで読む。レジスタ直接は ZMM、
/// メモリは m512。
fn ace_read_rm64(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
) -> Result<[u8; 64], InterpExit> {
    match polyisa_guest_x86::decode::rm_of(&mut env.backend, md, next_rip, seg, false, false) {
        polyisa_guest_x86::decode::Rm::Reg(_) => {
            Ok(zget64(env, polyisa_guest_x86::decode::rm_reg_x5(md)))
        }
        polyisa_guest_x86::decode::Rm::Mem { a, .. } => {
            let mut v = [0u8; 64];
            let acc = Access {
                endian: Endian::Le,
                align: Align::Natural,
                kind: AccessKind::DataRead,
            };
            env.backend
                .mem
                .read(VirtAddr(a), &mut v, acc)
                .map_err(|er| amx_mem_exit(a, er))?;
            Ok(v)
        }
    }
}

/// EVEX r/m 被演算子へ 64 バイトで書く。
fn ace_write_rm64(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    v: &[u8; 64],
) -> Result<(), InterpExit> {
    match polyisa_guest_x86::decode::rm_of(&mut env.backend, md, next_rip, seg, false, false) {
        polyisa_guest_x86::decode::Rm::Reg(_) => {
            zput64(env, polyisa_guest_x86::decode::rm_reg_x5(md), v);
            Ok(())
        }
        polyisa_guest_x86::decode::Rm::Mem { a, .. } => env
            .backend
            .mem
            .write(VirtAddr(a), v)
            .map_err(|er| amx_mem_exit(a, er)),
    }
}

/// AMX タイル命令の実行（B4b）。タイル状態（`CpuState::tmm`/
/// `tilecfg`）の更新は行数・列バイト数が実行時値なので、IR/意味論
/// DSL ではなくインタプリタ層の具体値で組む。対象命令なら実行して
/// `Some(結果)` を返し、それ以外は `None` で通常経路へ。
// tile/AMX/ACE 系命令の分類。これらは VEX エンコーディングだが
// ベクトル状態ではなく tile 状態を使い、許可条件は XCR0[18:17]。
pub(super) fn is_amx_tile_insn(insn: &polyisa_guest_x86::Insn) -> bool {
    use polyisa_guest_x86::Insn;
    matches!(
        *insn,
        Insn::Ldtilecfg
            | Insn::Sttilecfg
            | Insn::Tilerelease
            | Insn::Tilezero
            | Insn::Tileloadd
            | Insn::Tileloaddt1
            | Insn::Tileloaddrs
            | Insn::Tileloaddrst1
            | Insn::Tilestored
            | Insn::Tdpbssd
            | Insn::Tdpbsud
            | Insn::Tdpbusd
            | Insn::Tdpbuud
            | Insn::Tdpbf16ps
            | Insn::Tdpfp16ps
            | Insn::Tdpbf8ps
            | Insn::Tdpbhf8ps
            | Insn::Tdphbf8ps
            | Insn::Tdphf8ps
            | Insn::Tcmmimfp16ps
            | Insn::Tcmmrlfp16ps
            | Insn::Bsrinit
            | Insn::Bsrmovf
            | Insn::BsrmovhW
            | Insn::BsrmovhR
            | Insn::BsrmovlW
            | Insn::BsrmovlR
            | Insn::TilemovrowRGpr
            | Insn::TilemovrowRImm
            | Insn::TilemovrowWGpr
            | Insn::TilemovrowWImm
            | Insn::TilemovcolWGpr
            | Insn::TilemovcolWImm
            | Insn::Tcvtrowd2psGpr
            | Insn::Tcvtrowd2psImm
            | Insn::Tcvtrowps2bf16hGpr
            | Insn::Tcvtrowps2bf16hImm
            | Insn::Tcvtrowps2bf16lGpr
            | Insn::Tcvtrowps2bf16lImm
            | Insn::Tcvtrowps2phhGpr
            | Insn::Tcvtrowps2phhImm
            | Insn::Tcvtrowps2phlGpr
            | Insn::Tcvtrowps2phlImm
            | Insn::Top2bf16ps
            | Insn::Top2phps
            | Insn::Top1ps
            | Insn::Top1pd
            | Insn::Top4bssd
            | Insn::Top4bsud
            | Insn::Top4busd
            | Insn::Top4buud
            | Insn::Top4mxbf8ps
            | Insn::Top4mxbhf8ps
            | Insn::Top4mxhbf8ps
            | Insn::Top4mxhf8ps
            | Insn::Top4mxbssps
            | Insn::Top8fmxbf4ps
            | Insn::Top8fmxnssps
            | Insn::Top8fmxnsups
            | Insn::Top8fmxnusps
            | Insn::Top8fmxnuups
            | Insn::Top4mxbsups
            | Insn::Top4mxbusps
            | Insn::Top4mxbuups
    )
}

// BMI1/BMI2 の VEX GPR 演算。ベクトル状態を使わないので
// XCR0[2:1] の許可は要らない。
pub(super) fn is_gpr_vex_insn(insn: &polyisa_guest_x86::Insn) -> bool {
    use polyisa_guest_x86::Insn;
    matches!(
        *insn,
        Insn::AndnGvByEv
            | Insn::BlsrByEv
            | Insn::BlsmskByEv
            | Insn::BlsiByEv
            | Insn::BextrGvEvBy
            | Insn::BzhiGvEvBy
            | Insn::PdepGvByEv
            | Insn::PextGvByEv
            | Insn::MulxGvByEv
            | Insn::ShlxGvEvBy
            | Insn::ShrxGvEvBy
            | Insn::SarxGvEvBy
            | Insn::RorxGvEvIb
    )
}

pub(super) fn amx_tile_step(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    feats: u128,
) -> Option<Result<(), InterpExit>> {
    if !is_amx_tile_insn(&md.insn) {
        return None;
    }
    Some(amx_tile_exec(env, md, next_rip, seg, eip, feats))
}

/// `CpuState` 内のタイル構成の先頭オフセット（byte0=palette、
/// byte1=startRow、16..=47=colsb[16]、48..=63=rows[16]）。
const TILECFG_OFF: usize = core::mem::offset_of!(polyisa_guest_x86::CpuState, tilecfg);
const TMM_OFF: usize = core::mem::offset_of!(polyisa_guest_x86::CpuState, tmm);
const SCALEDATA_OFF: usize = core::mem::offset_of!(polyisa_guest_x86::CpuState, scaledata);

/// タイルの行数。`st` は `CpuState` のバイト列。
fn tile_rows(st: &[u8], t: u8) -> usize {
    usize::from(st[TILECFG_OFF + 48 + usize::from(t)])
}

/// タイルの 1 行のバイト数。
fn tile_colsb(st: &[u8], t: u8) -> usize {
    usize::from(u16::from_le_bytes([
        st[TILECFG_OFF + 16 + 2 * usize::from(t)],
        st[TILECFG_OFF + 17 + 2 * usize::from(t)],
    ]))
}

/// タイルが有効（構成済みかつ行・列が非 0）か。
fn tile_valid(st: &[u8], t: u8) -> bool {
    tile_rows(st, t) > 0 && tile_colsb(st, t) > 0
}

/// タイル `t` の行 `r` の先頭オフセット（行は colsb バイトずつ連続）。
fn tile_cell(st: &[u8], t: u8, r: usize) -> usize {
    TMM_OFF + usize::from(t) * 1024 + r * tile_colsb(st, t)
}

/// ACE の fixed-point sum を `x * 2^adjust` として FP32 RNE/FTZ へ変換する。
fn ace_fixpoint_to_f32(x: i128, adjust: i32) -> u32 {
    if x == 0 {
        return 0;
    }
    let sign = u32::from(x < 0) << 31;
    let mag = x.unsigned_abs();
    let hp = 127 - mag.leading_zeros() as i32;
    let shift = hp - 23;
    let mut mant: u64;
    let mut exp = hp + adjust;
    if shift > 0 {
        let sh = shift as u32;
        mant = (mag >> sh) as u64;
        let guard = (mag >> (sh - 1)) & 1 != 0;
        let sticky = sh > 1 && (mag & ((1u128 << (sh - 1)) - 1)) != 0;
        if guard && (sticky || mant & 1 != 0) {
            mant += 1;
        }
    } else {
        mant = (mag << (-shift) as u32) as u64;
    }
    if mant == 1 << 24 {
        mant >>= 1;
        exp += 1;
    }
    let biased = exp + 127;
    if biased > 254 {
        return sign | 0x7f80_0000;
    }
    if biased <= 0 {
        return sign;
    }
    sign | ((biased as u32) << 23) | (mant as u32 & 0x007f_ffff)
}

/// FTZ=1 で FP32 を加える。NaN は ACE の QNaN indefinite。
fn ace_add_f32_ftz(a: u32, b: u32) -> u32 {
    use polyisa_softfloat::{F32, Rm};
    let flush = |bits: u32| {
        if bits & 0x7f80_0000 == 0 && bits & 0x007f_ffff != 0 {
            bits & 0x8000_0000
        } else {
            bits
        }
    };
    let x = F32::from_bits(u64::from(flush(a)));
    let y = F32::from_bits(u64::from(flush(b)));
    let (r, _) = x.add_rm(y, Rm::Rne);
    if r.is_nan() {
        0xffc0_0000
    } else {
        flush(r.bits() as u32)
    }
}

/// x86 MXCSR/EVEX の rounding control を softfloat の丸め種別へ写す。
/// 00=RN、01=RD、10=RU、11=RZ。
fn ace_x86_rc(rc: u8) -> polyisa_softfloat::Rm {
    use polyisa_softfloat::Rm;
    match rc & 3 {
        1 => Rm::Rdn,
        2 => Rm::Rup,
        3 => Rm::Rtz,
        _ => Rm::Rne,
    }
}

/// softfloat の例外ビットを MXCSR status bit へ写す。
pub(super) fn ace_mxcsr_status(flags: u8) -> u32 {
    use polyisa_softfloat::{FP_NV, FP_NX, FP_OF, FP_UF};
    let mut v = 0;
    if flags & FP_NX != 0 {
        v |= 1 << 5;
    }
    if flags & FP_UF != 0 {
        v |= 1 << 4;
    }
    if flags & FP_OF != 0 {
        v |= 1 << 3;
    }
    if flags & FP_NV != 0 {
        v |= 1;
    }
    v
}

fn ace_f32_subnormal(bits: u32) -> bool {
    bits & 0x7f80_0000 == 0 && bits & 0x007f_ffff != 0
}

fn ace_f64_subnormal(bits: u64) -> bool {
    bits & 0x7ff0_0000_0000_0000 == 0 && bits & 0x000f_ffff_ffff_ffff != 0
}

/// TOP1PS の 1 要素 FMA。戻り値は結果と発生した MXCSR status bit。
fn ace_f32_mad_mxcsr(
    acc: u32,
    a: u32,
    b: u32,
    rm: polyisa_softfloat::Rm,
    daz: bool,
    ftz: bool,
) -> (u32, u32) {
    use polyisa_softfloat::F32;
    let mut status = 0;
    if !daz && (ace_f32_subnormal(acc) || ace_f32_subnormal(a) || ace_f32_subnormal(b)) {
        status |= 1 << 1;
    }
    let flush_in = |x: u32| {
        if daz && ace_f32_subnormal(x) {
            x & 0x8000_0000
        } else {
            x
        }
    };
    let av = F32::from_bits(u64::from(flush_in(a)));
    let bv = F32::from_bits(u64::from(flush_in(b)));
    let cv = F32::from_bits(u64::from(flush_in(acc)));
    let (r, f) = av.fmadd_rm(bv, cv, rm);
    let mut bits = r.bits() as u32;
    status |= ace_mxcsr_status(f);
    if ftz && ace_f32_subnormal(bits) {
        bits &= 0x8000_0000;
        status |= (1 << 5) | (1 << 4);
    }
    (bits, status)
}

/// TOP1PD の 1 要素 FMA。戻り値は結果と発生した MXCSR status bit。
fn ace_f64_mad_mxcsr(
    acc: u64,
    a: u64,
    b: u64,
    rm: polyisa_softfloat::Rm,
    daz: bool,
    ftz: bool,
) -> (u64, u32) {
    use polyisa_softfloat::F64;
    let mut status = 0;
    if !daz && (ace_f64_subnormal(acc) || ace_f64_subnormal(a) || ace_f64_subnormal(b)) {
        status |= 1 << 1;
    }
    let flush_in = |x: u64| {
        if daz && ace_f64_subnormal(x) {
            x & 0x8000_0000_0000_0000
        } else {
            x
        }
    };
    let av = F64::from_bits(flush_in(a));
    let bv = F64::from_bits(flush_in(b));
    let cv = F64::from_bits(flush_in(acc));
    let (r, f) = av.fmadd_rm(bv, cv, rm);
    let mut bits = r.bits();
    status |= ace_mxcsr_status(f);
    if ftz && ace_f64_subnormal(bits) {
        bits &= 0x8000_0000_0000_0000;
        status |= (1 << 5) | (1 << 4);
    }
    (bits, status)
}

/// MX block scale を integer mantissa と 2 の exponent へ分解する。
fn ace_scale_int_mantissa(scale: u8, e5m3: bool) -> (i128, i32) {
    if !e5m3 {
        return (1, i32::from(scale) - 127);
    }
    let exp = i32::from(scale >> 3 & 0x1f);
    let mant = i128::from(scale & 7);
    if exp == 0 {
        (mant, -17)
    } else {
        (mant + 8, exp - 18)
    }
}

fn ace_scaled_fixpoint_to_f32(acc: i128, sa: u8, sb: u8, fmt: u64, adjust: i32) -> u32 {
    if sa == 0xff || sb == 0xff {
        return 0xffc0_0000;
    }
    let e5 = fmt & 1 != 0;
    let (ma, ea) = ace_scale_int_mantissa(sa, e5);
    let (mb, eb) = ace_scale_int_mantissa(sb, e5);
    let scaled = acc * ma * mb;
    if scaled == 0 && acc != 0 {
        return u32::from(acc < 0) << 31;
    }
    ace_fixpoint_to_f32(scaled, adjust + ea + eb)
}

fn ace_fp4_fixed(nib: u8) -> i32 {
    let sign = nib & 8 != 0;
    let exp = nib >> 1 & 3;
    let mant = i32::from(nib & 1);
    let mag = if exp == 0 {
        mant
    } else {
        (2 + mant) << (exp - 1)
    };
    if sign { -mag } else { mag }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AceFp8Kind {
    Zero,
    Finite,
    Inf,
    Nan,
}

fn ace_fp8_kind(byte: u8, hf8: bool) -> AceFp8Kind {
    let (exp, frac) = if hf8 {
        (byte >> 3 & 0x0f, byte & 7)
    } else {
        (byte >> 2 & 0x1f, byte & 3)
    };
    let expmax = if hf8 { 0x0f } else { 0x1f };
    if exp == 0 && frac == 0 {
        AceFp8Kind::Zero
    } else if exp == expmax && (if hf8 { frac == 7 } else { frac != 0 }) {
        AceFp8Kind::Nan
    } else if !hf8 && exp == expmax && frac == 0 {
        AceFp8Kind::Inf
    } else {
        AceFp8Kind::Finite
    }
}

/// finite FP8 を指定 fixed-point scale 付き整数へ変換する。
/// BF8 は 2^16、HF8 は 2^9 を 1.0 とする。
fn ace_fp8_fixed(byte: u8, hf8: bool) -> i64 {
    let sign = byte & 0x80 != 0;
    let (exp, frac) = if hf8 {
        (i32::from(byte >> 3 & 0x0f), i64::from(byte & 7))
    } else {
        (i32::from(byte >> 2 & 0x1f), i64::from(byte & 3))
    };
    let (mant, shift) = if hf8 {
        let mant = if exp == 0 { frac } else { frac | 8 };
        (mant, if exp == 0 { 0 } else { exp - 1 })
    } else {
        let mant = if exp == 0 { frac } else { frac | 4 };
        (mant, if exp == 0 { 0 } else { exp - 1 })
    };
    let v = mant << shift;
    if sign { -v } else { v }
}

pub(super) fn amx_ud(eip: u32) -> InterpExit {
    InterpExit::Exception(polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::Undefined,
        code: 6,
        addr: Some(u64::from(eip)),
        in_delay_slot: false,
    })
}

pub(super) fn amx_gp(eip: u32) -> InterpExit {
    InterpExit::Exception(polyisa_sem::GuestException {
        kind: polyisa_sem::ExceptionKind::Protection,
        code: 0x0D,
        addr: Some(u64::from(eip)),
        in_delay_slot: false,
    })
}

/// タイル命令のメモリアクセスの失敗を例外に写す
/// （`InterpBackend::load` の `mem_exit` と同じ写像）。
pub(super) fn amx_mem_exit(addr: u64, e: polyisa_mem::MemError) -> InterpExit {
    match e {
        polyisa_mem::MemError::NotAligned => InterpExit::Exception(polyisa_sem::GuestException {
            kind: polyisa_sem::ExceptionKind::Align,
            code: 0,
            addr: Some(addr),
            in_delay_slot: false,
        }),
        polyisa_mem::MemError::PageFault | polyisa_mem::MemError::OutOfMemory => {
            InterpExit::Exception(polyisa_sem::GuestException {
                kind: polyisa_sem::ExceptionKind::PageFault,
                code: 0,
                addr: Some(addr),
                in_delay_slot: false,
            })
        }
    }
}

/// FTZ 規則で f32 の denormal 結果を符号付き zero へ落とす。
fn f32_ftz_bits(x: f32) -> u32 {
    let bits = x.to_bits();
    if bits & 0x7fff_ffff != 0 && bits & 0x7f80_0000 == 0 {
        bits & 0x8000_0000
    } else {
        bits
    }
}

/// FP16 のビットパターンを f32 に変換する。
fn f16_to_f32(h: u16) -> f32 {
    let s = if h & 0x8000 != 0 { -1.0f32 } else { 1.0 };
    let e = i32::from((h >> 10) & 0x1F);
    let m = u32::from(h & 0x3FF);
    if e == 0 {
        s * (m as f32) * 2f32.powi(-24)
    } else if e == 31 {
        if m == 0 { s * f32::INFINITY } else { f32::NAN }
    } else {
        s * (1024 + m) as f32 * 2f32.powi(e - 25)
    }
}

/// タイル命令の実体。sibmem の行アドレスは base+index*scale+disp
/// のうち index*scale が行ストライドになる（start は base+disp）。
fn amx_tile_exec(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    feats: u128,
) -> Result<(), InterpExit> {
    use polyisa_guest_x86::{Insn, decode, sem};
    // XCR0 の XTILECFG(17)|XTILEDATA(18) が両方立っていなければ #UD。
    let x0: u64 = env.backend.get(sem::xcr0_ref());
    if x0 & 0x6_0000 != 0x6_0000 {
        return Err(amx_ud(eip));
    }
    let acc_r = Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::DataRead,
    };
    // sibmem の行ベースとストライド。index=100b(+X=0) はストライド 0、
    // mod=00 base=101 は disp32 のみ（64 ビットでは RIP 相対）。
    let tile_ea = |env: &mut BareEnv| -> (u64, u64) {
        let s = md.sib;
        let idx_raw = (s >> 3) & 7;
        let no_index = idx_raw == 4 && (md.rex >> 1) & 1 == 0;
        let idx = idx_raw | (((md.rex >> 1) & 1) << 3);
        let base_raw = s & 7;
        let no_base = md.modrm >> 6 == 0 && base_raw == 5;
        let base = if no_base {
            md.disp as u64
        } else {
            let br = base_raw | ((md.rex & 1) << 3);
            let mut v = sem::read64(&mut env.backend, sem::Gpr(br));
            if md.asize == 32 {
                v &= 0xFFFF_FFFF;
            }
            (v as i64 + md.disp) as u64
        };
        let stride = if no_index {
            0
        } else {
            let mut v = sem::read64(&mut env.backend, sem::Gpr(idx));
            if md.asize == 32 {
                v &= 0xFFFF_FFFF;
            }
            v << (s >> 6)
        };
        (base.wrapping_add(seg), stride)
    };
    // メモリ形の EA（LDTILECFG/STTILECFG。タイル命令はリニア
    // アドレスを直接使い、modrm.reg の値は見ない）。
    let ea_mem = |env: &mut BareEnv| -> Result<u64, InterpExit> {
        // mod!=11 は必ず sibmem でも通常の EA 規則でも同じ並びの
        // バイトなので汎用 EA 評価で求める。
        match decode::rm_of(&mut env.backend, md, next_rip, seg, false, false) {
            decode::Rm::Mem { a, .. } => Ok(a),
            decode::Rm::Reg(_) => Err(amx_ud(eip)),
        }
    };
    let insn = md.insn;
    let xcr0_tile = env.backend.get(sem::xcr0_ref());
    // CPUID leaf 1D subleaf 0 は圧縮表の index 17。EAX[7:0] が
    // 最大 palette 番号（AMX=1、ACE=2）を報告する。
    // leaf 0x1D.0 の EAX bit0-7 が max_palette。LEAF_IDS の位置で
    // 引く（葉の追加で index がずれる事故を避けるため、数値ではなく
    // 葉番号から位置を引く）。
    let palette_leaf = polyisa_guest_x86::cpuid::LEAF_IDS
        .iter()
        .position(|&(leaf, sub)| leaf == 0x1D && sub == 0)
        .expect("leaf 0x1D.0 は LEAF_IDS にある");
    let max_palette_tile = env.backend.get(sem::cpuid_ref(palette_leaf, 0)) & 0xff;
    if matches!(insn, Insn::Top1ps | Insn::Top1pd) {
        const ACE_XCR0: u64 = 0x16_00e6;
        let src1 = decode::rm_reg_x5(md);
        if xcr0_tile & ACE_XCR0 != ACE_XCR0
            || env.backend.state[TILECFG_OFF] != 2
            || md.evex_z
            || md.evex_aaa != 0
            || decode::reg_x5(md) >= 8
            || (insn == Insn::Top1pd && src1 & 1 != 0)
        {
            return Err(amx_ud(eip));
        }
        let mxcsr: u32 = env.backend.get(sem::mxcsr_ref());
        let rc = if md.evex_b {
            md.evex_ll
        } else {
            ((mxcsr >> 13) & 3) as u8
        };
        let rm = ace_x86_rc(rc);
        let daz = mxcsr & 0x40 != 0;
        let ftz = mxcsr & 0x8000 != 0;
        let t = usize::from(md.modrm >> 3 & 7);
        let base = TMM_OFF + t * 1024;
        let mut tile = [0u8; 1024];
        tile.copy_from_slice(&env.backend.state[base..base + 1024]);
        let mut status = 0u32;
        if insn == Insn::Top1ps {
            let a = zget64(env, src1);
            let bvec = zget64(env, md.vex_v);
            for row in 0..16usize {
                let av = u32::from_le_bytes(a[row * 4..row * 4 + 4].try_into().unwrap());
                for col in 0..16usize {
                    let bv = u32::from_le_bytes(bvec[col * 4..col * 4 + 4].try_into().unwrap());
                    let at = row * 64 + col * 4;
                    let acc = u32::from_le_bytes(tile[at..at + 4].try_into().unwrap());
                    let (out, st) = ace_f32_mad_mxcsr(acc, av, bv, rm, daz, ftz);
                    status |= st;
                    tile[at..at + 4].copy_from_slice(&out.to_le_bytes());
                }
            }
        } else {
            let alo = zget64(env, src1);
            let ahi = zget64(env, src1 + 1);
            let bvec = zget64(env, md.vex_v);
            for row in 0..16usize {
                let src = if row < 8 { &alo } else { &ahi };
                let lane = row & 7;
                let av = u64::from_le_bytes(src[lane * 8..lane * 8 + 8].try_into().unwrap());
                for col in 0..8usize {
                    let bv = u64::from_le_bytes(bvec[col * 8..col * 8 + 8].try_into().unwrap());
                    let at = row * 64 + col * 8;
                    let acc = u64::from_le_bytes(tile[at..at + 8].try_into().unwrap());
                    let (out, st) = ace_f64_mad_mxcsr(acc, av, bv, rm, daz, ftz);
                    status |= st;
                    tile[at..at + 8].copy_from_slice(&out.to_le_bytes());
                }
            }
        }
        // EVEX.b=1 は SAE なので status を書かず #XM も発生させない。
        if !md.evex_b {
            env.backend.set(sem::mxcsr_ref(), mxcsr | status);
            let unmasked = [(0u8, 7u8), (1, 8), (3, 10), (4, 11), (5, 12)]
                .iter()
                .any(|&(st, mask)| status & (1 << st) != 0 && mxcsr & (1 << mask) == 0);
            if unmasked {
                return Err(InterpExit::Exception(polyisa_sem::GuestException {
                    kind: ExceptionKind::Fp,
                    code: 19,
                    addr: Some(u64::from(eip)),
                    in_delay_slot: false,
                }));
            }
        }
        env.backend.state[base..base + 1024].copy_from_slice(&tile);
        return Ok(());
    }
    if matches!(
        insn,
        Insn::Top2bf16ps
            | Insn::Top2phps
            | Insn::Top4bssd
            | Insn::Top4bsud
            | Insn::Top4busd
            | Insn::Top4buud
            | Insn::Top4mxbf8ps
            | Insn::Top4mxbhf8ps
            | Insn::Top4mxhbf8ps
            | Insn::Top4mxhf8ps
            | Insn::Top4mxbssps
            | Insn::Top8fmxbf4ps
            | Insn::Top8fmxnssps
            | Insn::Top8fmxnsups
            | Insn::Top8fmxnusps
            | Insn::Top8fmxnuups
            | Insn::Top4mxbsups
            | Insn::Top4mxbusps
            | Insn::Top4mxbuups
    ) {
        const ACE_XCR0: u64 = 0x16_00e6;
        if xcr0_tile & ACE_XCR0 != ACE_XCR0
            || env.backend.state[TILECFG_OFF] != 2
            || md.evex_b
            || md.evex_z
            || md.evex_aaa != 0
            || decode::reg_x5(md) >= 8
        {
            return Err(amx_ud(eip));
        }
        let t = usize::from(md.modrm >> 3 & 7);
        let a = zget64(env, decode::rm_reg_x5(md));
        let bvec = zget64(env, md.vex_v);
        let base = TMM_OFF + t * 1024;
        for row in 0..16usize {
            let aq = u32::from_le_bytes(a[row * 4..row * 4 + 4].try_into().unwrap());
            for col in 0..16usize {
                let bq = u32::from_le_bytes(bvec[col * 4..col * 4 + 4].try_into().unwrap());
                let at = base + row * 64 + col * 4;
                if matches!(
                    insn,
                    Insn::Top4mxbf8ps
                        | Insn::Top4mxbhf8ps
                        | Insn::Top4mxhbf8ps
                        | Insn::Top4mxhf8ps
                        | Insn::Top4mxbssps
                        | Insn::Top8fmxbf4ps
                        | Insn::Top8fmxnssps
                        | Insn::Top8fmxnsups
                        | Insn::Top8fmxnusps
                        | Insn::Top8fmxnuups
                        | Insn::Top4mxbsups
                        | Insn::Top4mxbusps
                        | Insn::Top4mxbuups
                ) {
                    let a_group = (md.imm & 3) as usize;
                    let b_group = ((md.imm >> 3) & 3) as usize;
                    let ascale = env.backend.state[SCALEDATA_OFF + 64 + row * 4 + a_group];
                    let bscale = env.backend.state[SCALEDATA_OFF + col * 4 + b_group];
                    let sop_fp32 = if ascale == 0xff || bscale == 0xff {
                        0xffc0_0000
                    } else if matches!(
                        insn,
                        Insn::Top4mxbssps
                            | Insn::Top4mxbsups
                            | Insn::Top4mxbusps
                            | Insn::Top4mxbuups
                    ) {
                        let a_signed = matches!(insn, Insn::Top4mxbssps | Insn::Top4mxbsups);
                        let b_signed = matches!(insn, Insn::Top4mxbssps | Insn::Top4mxbusps);
                        let mut sop = 0i128;
                        for k in 0..4usize {
                            let x = (aq >> (k * 8)) as u8;
                            let y = (bq >> (k * 8)) as u8;
                            let av = if a_signed {
                                i128::from(x as i8)
                            } else {
                                i128::from(x)
                            };
                            let bv = if b_signed {
                                i128::from(y as i8)
                            } else {
                                i128::from(y)
                            };
                            sop += av * bv;
                        }
                        ace_scaled_fixpoint_to_f32(sop, ascale, bscale, 0, -12)
                    } else if matches!(
                        insn,
                        Insn::Top8fmxnssps
                            | Insn::Top8fmxnsups
                            | Insn::Top8fmxnusps
                            | Insn::Top8fmxnuups
                    ) {
                        let a_signed = matches!(insn, Insn::Top8fmxnssps | Insn::Top8fmxnsups);
                        let b_signed = matches!(insn, Insn::Top8fmxnssps | Insn::Top8fmxnusps);
                        let mut sop = 0i128;
                        for k in 0..8usize {
                            let x = (aq >> (k * 4)) as u8 & 0xf;
                            let y = (bq >> (k * 4)) as u8 & 0xf;
                            let av = if a_signed && x & 8 != 0 {
                                i128::from(x) - 16
                            } else {
                                i128::from(x)
                            };
                            let bv = if b_signed && y & 8 != 0 {
                                i128::from(y) - 16
                            } else {
                                i128::from(y)
                            };
                            sop += av * bv;
                        }
                        ace_scaled_fixpoint_to_f32(sop, ascale, bscale, md.imm >> 6, 0)
                    } else if insn == Insn::Top8fmxbf4ps {
                        let mut sop = 0i128;
                        for k in 0..8usize {
                            let av = ace_fp4_fixed((aq >> (k * 4)) as u8 & 0xf);
                            let bv = ace_fp4_fixed((bq >> (k * 4)) as u8 & 0xf);
                            sop += i128::from(av * bv);
                        }
                        // fp4 fixpoint は 2×値。ドラフト仕様の factor=2 に従う。
                        ace_scaled_fixpoint_to_f32(sop, ascale, bscale, md.imm >> 6, -2)
                    } else {
                        let a_hf = matches!(insn, Insn::Top4mxhbf8ps | Insn::Top4mxhf8ps);
                        let b_hf = matches!(insn, Insn::Top4mxbhf8ps | Insn::Top4mxhf8ps);
                        let mut sop = 0i128;
                        let mut inf_sign: Option<bool> = None;
                        let mut bad = false;
                        for k in 0..4usize {
                            let ab = (aq >> (k * 8)) as u8;
                            let bb = (bq >> (k * 8)) as u8;
                            let ak = ace_fp8_kind(ab, a_hf);
                            let bk = ace_fp8_kind(bb, b_hf);
                            if ak == AceFp8Kind::Nan
                                || bk == AceFp8Kind::Nan
                                || (ak == AceFp8Kind::Inf && bk == AceFp8Kind::Zero)
                                || (bk == AceFp8Kind::Inf && ak == AceFp8Kind::Zero)
                            {
                                bad = true;
                                break;
                            }
                            if ak == AceFp8Kind::Inf || bk == AceFp8Kind::Inf {
                                let neg = (ab ^ bb) & 0x80 != 0;
                                if inf_sign.is_some_and(|old| old != neg) {
                                    bad = true;
                                    break;
                                }
                                inf_sign = Some(neg);
                            } else {
                                sop += i128::from(ace_fp8_fixed(ab, a_hf))
                                    * i128::from(ace_fp8_fixed(bb, b_hf));
                            }
                        }
                        if bad {
                            0xffc0_0000
                        } else if let Some(neg) = inf_sign {
                            (u32::from(neg) << 31) | 0x7f80_0000
                        } else {
                            let factor = match (a_hf, b_hf) {
                                (false, false) => 32,
                                (true, true) => 18,
                                _ => 25,
                            };
                            let adjust = -factor + i32::from(ascale) + i32::from(bscale) - 254;
                            ace_fixpoint_to_f32(sop, adjust)
                        }
                    };
                    let oldbits =
                        u32::from_le_bytes(env.backend.state[at..at + 4].try_into().unwrap());
                    let out = if sop_fp32 == 0xffc0_0000 {
                        sop_fp32
                    } else {
                        ace_add_f32_ftz(oldbits, sop_fp32)
                    };
                    env.backend.state[at..at + 4].copy_from_slice(&out.to_le_bytes());
                } else if insn == Insn::Top2phps {
                    use polyisa_softfloat::{F16, F32, Rm};
                    let f32new = |bits: u32| F32::from_bits(u64::from(bits));
                    let half = |bits: u16| F16::from_bits(u64::from(bits)).to_f32(Rm::Rne).0;
                    let ftz = |f: F32| {
                        let bits = f.bits() as u32;
                        if bits & 0x7f80_0000 == 0 && bits & 0x007f_ffff != 0 {
                            f32new(bits & 0x8000_0000)
                        } else {
                            f
                        }
                    };
                    let indef = || F32::from_bits(0xffc0_0000);
                    let mul = |x: F32, y: F32| {
                        let (r, _) = x.mul_rm(y, Rm::Rne);
                        if r.is_nan() { indef() } else { r }
                    };
                    let add_ftz = |x: F32, y: F32| {
                        let (r, _) = x.add_rm(y, Rm::Rne);
                        if r.is_nan() { indef() } else { ftz(r) }
                    };
                    let a0 = half(aq as u16);
                    let a1 = half((aq >> 16) as u16);
                    let b0 = half(bq as u16);
                    let b1 = half((bq >> 16) as u16);
                    let p0 = mul(a0, b0);
                    let p1 = mul(a1, b1);
                    let sop = add_ftz(p0, p1);
                    let oldbits =
                        u32::from_le_bytes(env.backend.state[at..at + 4].try_into().unwrap());
                    let acc = f32new(
                        if oldbits & 0x7f80_0000 == 0 && oldbits & 0x007f_ffff != 0 {
                            oldbits & 0x8000_0000
                        } else {
                            oldbits
                        },
                    );
                    let out = add_ftz(acc, sop);
                    env.backend.state[at..at + 4]
                        .copy_from_slice(&(out.bits() as u32).to_le_bytes());
                } else if insn == Insn::Top2bf16ps {
                    use polyisa_softfloat::{F32, Rm};
                    let bf = |w: u16| {
                        let x = u32::from(w);
                        if x & 0x7f80 == 0 && x & 0x7f != 0 {
                            (x & 0x8000) << 16
                        } else {
                            x << 16
                        }
                    };
                    let f32new = |bits: u32| F32::from_bits(u64::from(bits));
                    let ftz = |f: F32| {
                        let bits = f.bits() as u32;
                        if bits & 0x7f80_0000 == 0 && bits & 0x007f_ffff != 0 {
                            f32new(bits & 0x8000_0000)
                        } else {
                            f
                        }
                    };
                    let indef = || F32::from_bits(0xffc0_0000);
                    let mul = |x: F32, y: F32| {
                        let (r, _) = x.mul_rm(y, Rm::Rne);
                        if r.is_nan() { indef() } else { r }
                    };
                    let add_ftz = |x: F32, y: F32| {
                        let (r, _) = x.add_rm(y, Rm::Rne);
                        if r.is_nan() { indef() } else { ftz(r) }
                    };
                    let aw = u32::from(aq as u16);
                    let ah = aq >> 16;
                    let bw = u32::from(bq as u16);
                    let bh = bq >> 16;
                    let a0 = f32new(bf(aw as u16));
                    let a1 = f32new(bf(ah as u16));
                    let b0 = f32new(bf(bw as u16));
                    let b1 = f32new(bf(bh as u16));
                    let p0 = mul(a0, b0);
                    let p1 = mul(a1, b1);
                    let sop = add_ftz(p0, p1);
                    let oldbits =
                        u32::from_le_bytes(env.backend.state[at..at + 4].try_into().unwrap());
                    let acc = f32new(
                        if oldbits & 0x7f80_0000 == 0 && oldbits & 0x007f_ffff != 0 {
                            oldbits & 0x8000_0000
                        } else {
                            oldbits
                        },
                    );
                    let out = add_ftz(acc, sop);
                    env.backend.state[at..at + 4]
                        .copy_from_slice(&(out.bits() as u32).to_le_bytes());
                } else {
                    let aval = |k: usize| {
                        let x = (aq >> (k * 8)) as u8;
                        if matches!(insn, Insn::Top4bssd | Insn::Top4bsud) {
                            i32::from(x as i8)
                        } else {
                            i32::from(x)
                        }
                    };
                    let bval = |k: usize| {
                        let x = (bq >> (k * 8)) as u8;
                        if matches!(insn, Insn::Top4bssd | Insn::Top4busd) {
                            i32::from(x as i8)
                        } else {
                            i32::from(x)
                        }
                    };
                    let mut acc = 0i32;
                    for k in 0..4usize {
                        acc += aval(k) * bval(k);
                    }
                    let old = i32::from_le_bytes(env.backend.state[at..at + 4].try_into().unwrap());
                    env.backend.state[at..at + 4]
                        .copy_from_slice(&old.wrapping_add(acc).to_le_bytes());
                }
            }
        }
        return Ok(());
    }
    if matches!(
        insn,
        Insn::TilemovrowRGpr
            | Insn::TilemovrowRImm
            | Insn::TilemovrowWGpr
            | Insn::TilemovrowWImm
            | Insn::TilemovcolWGpr
            | Insn::TilemovcolWImm
            | Insn::Tcvtrowd2psGpr
            | Insn::Tcvtrowd2psImm
            | Insn::Tcvtrowps2bf16hGpr
            | Insn::Tcvtrowps2bf16hImm
            | Insn::Tcvtrowps2bf16lGpr
            | Insn::Tcvtrowps2bf16lImm
            | Insn::Tcvtrowps2phhGpr
            | Insn::Tcvtrowps2phhImm
            | Insn::Tcvtrowps2phlGpr
            | Insn::Tcvtrowps2phlImm
    ) {
        // AMX-AVX512-only では SCALEDATA(bit20) を使わない。
        // ACE 実装では read 系も ACE 例外クラスに従い bit20 を要求する。
        const AMX_AVX512_XCR0: u64 = 0x6_00e6;
        const ACE_XCR0: u64 = 0x16_00e6;
        let xcr0_need = if feats & polyisa_guest_x86::FEAT_ACE != 0 {
            ACE_XCR0
        } else {
            AMX_AVX512_XCR0
        };
        let cvt_form = matches!(
            insn,
            Insn::Tcvtrowd2psGpr
                | Insn::Tcvtrowd2psImm
                | Insn::Tcvtrowps2bf16hGpr
                | Insn::Tcvtrowps2bf16hImm
                | Insn::Tcvtrowps2bf16lGpr
                | Insn::Tcvtrowps2bf16lImm
                | Insn::Tcvtrowps2phhGpr
                | Insn::Tcvtrowps2phhImm
                | Insn::Tcvtrowps2phlGpr
                | Insn::Tcvtrowps2phlImm
        );
        let read_form = cvt_form || matches!(insn, Insn::TilemovrowRGpr | Insn::TilemovrowRImm);
        let imm_form = matches!(
            insn,
            Insn::TilemovrowRImm
                | Insn::TilemovrowWImm
                | Insn::TilemovcolWImm
                | Insn::Tcvtrowd2psImm
                | Insn::Tcvtrowps2bf16hImm
                | Insn::Tcvtrowps2bf16lImm
                | Insn::Tcvtrowps2phhImm
                | Insn::Tcvtrowps2phlImm
        );
        let palette = env.backend.state[TILECFG_OFF];
        // read/convert は ACE では palette1/2 の両方で有効、
        // write/column は palette2 専用。
        let palette_ok = if read_form {
            palette != 0
        } else {
            palette == 2
        };
        if xcr0_tile & xcr0_need != xcr0_need
            || !palette_ok
            || md.evex_b
            || md.evex_z
            || md.evex_aaa != 0
        {
            return Err(amx_ud(eip));
        }
        let rowcol = if imm_form {
            md.imm & 0xf
        } else {
            // GPR 形では vvvv が row/column 指定レジスタ。V'=1 なので
            // 上位ビットは使えない。
            if md.vex_v & 0x10 != 0 {
                return Err(amx_ud(eip));
            }
            sem::read64(&mut env.backend, sem::Gpr(md.vex_v)) & 0xf
        };
        let tmm_off = |t: u8| TMM_OFF + usize::from(t) * 1024;
        if read_form {
            let dst = decode::reg_x5(md);
            let t = md.modrm & 7;
            if decode::rm_reg_x5(md) >= 8 {
                return Err(amx_ud(eip));
            }
            // AMX-AVX512 の AMX-E7/E8 は colsb の dword 整列を要求する。
            // ACE 例外クラスにはこの条件がないので、ACE 実装では掛けない。
            let amx_colsb_bad = feats & polyisa_guest_x86::FEAT_ACE == 0
                && !tile_colsb(&env.backend.state, t).is_multiple_of(4);
            if palette == 1 && (!tile_valid(&env.backend.state, t) || amx_colsb_bad) {
                return Err(amx_ud(eip));
            }
            let mut v = [0u8; 64];
            let base = tmm_off(t) + rowcol as usize * 64;
            if cvt_form {
                use polyisa_softfloat::{F32, Rm};
                let flush32 = |bits: u32| {
                    if bits & 0x7f80_0000 == 0 && bits & 0x007f_ffff != 0 {
                        bits & 0x8000_0000
                    } else {
                        bits
                    }
                };
                let mut rowbytes = [0u8; 64];
                if palette == 1 {
                    let rows = tile_rows(&env.backend.state, t);
                    let colsb = tile_colsb(&env.backend.state, t);
                    if (rowcol as usize) < rows {
                        let srcbase = tmm_off(t) + rowcol as usize * colsb;
                        let n = colsb.min(64);
                        rowbytes[..n].copy_from_slice(&env.backend.state[srcbase..srcbase + n]);
                    }
                } else {
                    rowbytes.copy_from_slice(&env.backend.state[base..base + 64]);
                }
                for col in 0..16usize {
                    let at = col * 4;
                    let raw = u32::from_le_bytes(rowbytes[at..at + 4].try_into().unwrap());
                    match insn {
                        Insn::Tcvtrowd2psGpr | Insn::Tcvtrowd2psImm => {
                            let (f, _) = F32::from_i64(i64::from(raw as i32), Rm::Rne);
                            v[col * 4..col * 4 + 4]
                                .copy_from_slice(&(f.bits() as u32).to_le_bytes());
                        }
                        Insn::Tcvtrowps2bf16hGpr
                        | Insn::Tcvtrowps2bf16hImm
                        | Insn::Tcvtrowps2bf16lGpr
                        | Insn::Tcvtrowps2bf16lImm => {
                            let mut w =
                                if raw & 0x7f80_0000 == 0x7f80_0000 && raw & 0x007f_ffff != 0 {
                                    ((raw >> 16) | 0x0040) as u64
                                } else {
                                    let (f, _) =
                                        F32::from_bits(u64::from(flush32(raw))).to_bf16(Rm::Rne);
                                    f.bits()
                                };
                            // FTZ=1 固定なので BF16 denormal 出力は符号付き零。
                            if w & 0x7f80 == 0 && w & 0x7f != 0 {
                                w &= 0x8000;
                            }
                            let pos = if matches!(
                                insn,
                                Insn::Tcvtrowps2bf16hGpr | Insn::Tcvtrowps2bf16hImm
                            ) {
                                2
                            } else {
                                0
                            };
                            v[col * 4 + pos..col * 4 + pos + 2]
                                .copy_from_slice(&(w as u16).to_le_bytes());
                        }
                        _ => {
                            let fbits = if raw & 0x7f80_0000 == 0x7f80_0000
                                && raw & 0x007f_ffff != 0
                            {
                                u64::from(((raw >> 16) & 0x8000) | 0x7e00 | ((raw >> 13) & 0x01ff))
                            } else {
                                let (f, _) =
                                    F32::from_bits(u64::from(flush32(raw))).to_f16(Rm::Rne);
                                f.bits()
                            };
                            let pos = if matches!(
                                insn,
                                Insn::Tcvtrowps2phhGpr | Insn::Tcvtrowps2phhImm
                            ) {
                                2
                            } else {
                                0
                            };
                            v[col * 4 + pos..col * 4 + pos + 2]
                                .copy_from_slice(&(fbits as u16).to_le_bytes());
                        }
                    }
                }
            } else if palette == 1 {
                let rows = tile_rows(&env.backend.state, t);
                let colsb = tile_colsb(&env.backend.state, t);
                if (rowcol as usize) < rows {
                    let srcbase = tmm_off(t) + rowcol as usize * colsb;
                    let n = colsb.min(64);
                    v[..n].copy_from_slice(&env.backend.state[srcbase..srcbase + n]);
                }
            } else {
                v.copy_from_slice(&env.backend.state[base..base + 64]);
            }
            zput64(env, dst, &v);
        } else {
            let t = md.modrm >> 3 & 7;
            if decode::reg_x5(md) >= 8 {
                return Err(amx_ud(eip));
            }
            let src = zget64(env, decode::rm_reg_x5(md));
            let base = tmm_off(t);
            if matches!(insn, Insn::TilemovrowWGpr | Insn::TilemovrowWImm) {
                let row = base + rowcol as usize * 64;
                env.backend.state[row..row + 64].copy_from_slice(&src);
            } else {
                for r in 0..16usize {
                    let dword = u32::from_le_bytes(src[r * 4..r * 4 + 4].try_into().unwrap());
                    let at = base + r * 64 + rowcol as usize * 4;
                    env.backend.state[at..at + 4].copy_from_slice(&dword.to_le_bytes());
                }
            }
        }
        env.backend.state[TILECFG_OFF + 1] = 0;
        return Ok(());
    }
    if matches!(
        insn,
        Insn::Bsrinit
            | Insn::Bsrmovf
            | Insn::BsrmovhW
            | Insn::BsrmovhR
            | Insn::BsrmovlW
            | Insn::BsrmovlR
    ) {
        // ACE-E2/E3/E5 の実行条件。ユーザーモードモデルでは
        // CR0/CR4 は常に許可済みとして、XCR0 と palette 2 を検査する。
        const ACE_XCR0: u64 = 0x16_00e6;
        let need = if insn == Insn::Bsrinit {
            0x16_0000
        } else {
            ACE_XCR0
        };
        if xcr0_tile & need != need {
            return Err(amx_ud(eip));
        }
        if env.backend.state[TILECFG_OFF] != 2 {
            return Err(amx_ud(eip));
        }
        if insn != Insn::Bsrinit {
            // bsr0 固定（reg の拡張ビット込みで 0）、z/b/opmask なし。
            if decode::reg_x5(md) != 0 || md.evex_b || md.evex_z || md.evex_aaa != 0 {
                return Err(amx_ud(eip));
            }
        }
        match insn {
            Insn::Bsrinit => {
                env.backend.state[SCALEDATA_OFF..SCALEDATA_OFF + 128].fill(0x7f);
            }
            Insn::Bsrmovf => {
                let upper = zget64(env, md.vex_v);
                let lower = ace_read_rm64(env, md, next_rip, seg)?;
                env.backend.state[SCALEDATA_OFF..SCALEDATA_OFF + 64].copy_from_slice(&lower);
                env.backend.state[SCALEDATA_OFF + 64..SCALEDATA_OFF + 128].copy_from_slice(&upper);
            }
            Insn::BsrmovhW | Insn::BsrmovlW => {
                let v = ace_read_rm64(env, md, next_rip, seg)?;
                let off = if insn == Insn::BsrmovhW { 64 } else { 0 };
                env.backend.state[SCALEDATA_OFF + off..SCALEDATA_OFF + off + 64]
                    .copy_from_slice(&v);
            }
            Insn::BsrmovhR | Insn::BsrmovlR => {
                let off = if insn == Insn::BsrmovhR { 64 } else { 0 };
                let mut v = [0u8; 64];
                v.copy_from_slice(
                    &env.backend.state[SCALEDATA_OFF + off..SCALEDATA_OFF + off + 64],
                );
                ace_write_rm64(env, md, next_rip, seg, &v)?;
            }
            _ => unreachable!(),
        }
        return Ok(());
    }
    let st = &mut env.backend.state;
    match insn {
        Insn::Ldtilecfg | Insn::Sttilecfg => {
            let ea = ea_mem(env)?;
            let st = &mut env.backend.state;
            if insn == Insn::Ldtilecfg {
                let mut cfg = [0u8; 64];
                env.backend
                    .mem
                    .read(VirtAddr(ea), &mut cfg, acc_r)
                    .map_err(|e| amx_mem_exit(ea, e))?;
                // palette0 は解放、palette1 は AMX、palette2 は ACE。
                // palette2 は XCR0[20,18:17] が全て有効なときだけ選べる。
                if cfg[0] > 2 {
                    return Err(amx_gp(eip));
                }
                let xcr0 = xcr0_tile;
                let amx_bits = 1 << 17 | 1 << 18;
                if cfg[0] == 1 && xcr0 & amx_bits != amx_bits {
                    return Err(amx_gp(eip));
                }
                let max_palette = max_palette_tile;
                if cfg[0] == 2
                    && (max_palette < 2 || xcr0 & (amx_bits | 1 << 20) != (amx_bits | 1 << 20))
                {
                    return Err(amx_gp(eip));
                }
                if cfg[0] == 1 {
                    // bytes2-15 の予約域と、palette1 で使わない
                    // tile8-15 の colsb/rows は 0 必須。
                    if cfg[2..16].iter().any(|&b| b != 0)
                        || cfg[32..48].iter().any(|&b| b != 0)
                        || cfg[56..64].iter().any(|&b| b != 0)
                    {
                        return Err(amx_gp(eip));
                    }
                    for i in 0..8 {
                        let cb = u16::from_le_bytes([cfg[16 + 2 * i], cfg[17 + 2 * i]]);
                        // colsb<=64・rows<=16・片方だけ 0 は #GP。
                        if cb > 64 || cfg[48 + i] > 16 || (cb == 0) != (cfg[48 + i] == 0) {
                            return Err(amx_gp(eip));
                        }
                    }
                }
                // ACE palette は固定形状で、bytes1-63 はすべて予約。
                if cfg[0] == 2 && cfg[1..].iter().any(|&b| b != 0) {
                    return Err(amx_gp(eip));
                }
                if cfg[0] == 0 {
                    // palette 0 は release。メモリ上の他バイトは無視し、
                    // architectural な tilecfg は init state の全零になる。
                    st[TILECFG_OFF..TILECFG_OFF + 64].fill(0);
                } else {
                    st[TILECFG_OFF..TILECFG_OFF + 64].copy_from_slice(&cfg);
                }
                st[TMM_OFF..TMM_OFF + 8 * 1024].fill(0);
                st[SCALEDATA_OFF..SCALEDATA_OFF + 128].fill(0x7f);
            } else {
                env.backend
                    .mem
                    .write(VirtAddr(ea), &st[TILECFG_OFF..TILECFG_OFF + 64])
                    .map_err(|e| amx_mem_exit(ea, e))?;
            }
            return Ok(());
        }
        Insn::Tilerelease => {
            st[TILECFG_OFF..TILECFG_OFF + 64].fill(0);
            st[TMM_OFF..TMM_OFF + 8 * 1024].fill(0);
            st[SCALEDATA_OFF..SCALEDATA_OFF + 128].fill(0x7f);
            return Ok(());
        }
        _ => {}
    }
    // TILEZERO は palette1/2、load/store と内積は palette1 が前提。
    let palette = st[TILECFG_OFF];
    if palette != 1 && !(palette == 2 && insn == Insn::Tilezero) {
        return Err(amx_ud(eip));
    }
    let dst = (md.modrm >> 3) & 7;
    match insn {
        Insn::Tilezero => {
            if md.rex & 4 != 0 || (palette == 1 && !tile_valid(st, dst)) {
                return Err(amx_ud(eip));
            }
            let n = if palette == 2 {
                1024
            } else {
                tile_rows(st, dst) * tile_colsb(st, dst)
            };
            st[TMM_OFF + usize::from(dst) * 1024..TMM_OFF + usize::from(dst) * 1024 + n].fill(0);
            Ok(())
        }
        Insn::Tileloadd
        | Insn::Tileloaddt1
        | Insn::Tileloaddrs
        | Insn::Tileloaddrst1
        | Insn::Tilestored => {
            let (load, t) = if insn == Insn::Tilestored {
                (false, dst)
            } else {
                (true, dst)
            };
            // colsb は 4 バイト単位、startRow < rows、reg 側の
            // R 拡張ビット（tmm8-15 を指す）は #UD。
            if !tile_valid(st, t)
                || md.rex & 4 != 0
                || !md.has_sib
                || !tile_colsb(st, t).is_multiple_of(4)
                || usize::from(st[TILECFG_OFF + 1]) >= tile_rows(st, t)
            {
                return Err(amx_ud(eip));
            }
            let (base, stride) = tile_ea(env);
            let st = &mut env.backend.state;
            let colsb = tile_colsb(st, t);
            let srow = usize::from(st[TILECFG_OFF + 1]);
            for r in srow..tile_rows(st, t) {
                let a = base.wrapping_add(stride.wrapping_mul(r as u64));
                let cell = TMM_OFF + usize::from(t) * 1024 + r * colsb;
                if load {
                    let mut row = vec![0u8; colsb];
                    if let Err(e) = env.backend.mem.read(VirtAddr(a), &mut row, acc_r) {
                        // TILELOADD/TILESTORED は restartable。fault した行を
                        // startRow に残し、既に完了した行は保持する。
                        st[TILECFG_OFF + 1] = r as u8;
                        return Err(amx_mem_exit(a, e));
                    }
                    st[cell..cell + colsb].copy_from_slice(&row);
                } else {
                    let row = st[cell..cell + colsb].to_vec();
                    if let Err(e) = env.backend.mem.write(VirtAddr(a), &row) {
                        st[TILECFG_OFF + 1] = r as u8;
                        return Err(amx_mem_exit(a, e));
                    }
                }
            }
            st[TILECFG_OFF + 1] = 0;
            Ok(())
        }
        _ => {
            // TDP/TCMM: dst=modrm.reg、src1=modrm.r/m、src2=vvvv。
            let s1 = md.modrm & 7;
            let s2 = decode::vvv_t(md);
            // 全て別レジスタ・vvvv<8・拡張ビットなし・rows(s1)=rows(dst)
            // が実機の受理条件。
            if !tile_valid(st, dst)
                || !tile_valid(st, s1)
                || !tile_valid(st, s2)
                || dst == s1
                || dst == s2
                || s1 == s2
                || md.vex_v > 7
                || md.rex & 7 != 0
                || tile_rows(st, s1) != tile_rows(st, dst)
            {
                return Err(amx_ud(eip));
            }
            // 形状の整合: 積和は dst が M×N dword、src1 が M×(4K) バイト
            // （FP16/BF16 では M×(2K) 要素）、src2 が K×N dword。
            let md_rows = tile_rows(st, dst);
            let md_cols = tile_colsb(st, dst) / 4;
            if !tile_colsb(st, dst).is_multiple_of(4) || !tile_colsb(st, s2).is_multiple_of(4) {
                return Err(amx_ud(eip));
            }
            if tile_colsb(st, s2) != tile_colsb(st, dst) {
                return Err(amx_ud(eip));
            }
            let int8 = matches!(
                insn,
                Insn::Tdpbssd | Insn::Tdpbsud | Insn::Tdpbusd | Insn::Tdpbuud
            );
            let k = if int8 {
                // INT8 は src1 の 4 バイト=内積の 1 ステップ。
                if tile_colsb(st, s1) != 4 * tile_rows(st, s2) {
                    return Err(amx_ud(eip));
                }
                tile_rows(st, s2)
            } else {
                // BF16/FP16/複素 FP16 は 4 バイト=1 要素対。
                if tile_colsb(st, s1) != 4 * tile_rows(st, s2)
                    || !tile_colsb(st, s1).is_multiple_of(4)
                {
                    return Err(amx_ud(eip));
                }
                tile_rows(st, s2)
            };
            let st = &mut env.backend.state;
            for m in 0..md_rows {
                for n in 0..md_cols {
                    let dcell = TMM_OFF + usize::from(dst) * 1024 + m * tile_colsb(st, dst) + 4 * n;
                    match insn {
                        Insn::Tdpbf8ps | Insn::Tdpbhf8ps | Insn::Tdphbf8ps | Insn::Tdphf8ps => {
                            let a_hf = matches!(insn, Insn::Tdphbf8ps | Insn::Tdphf8ps);
                            let b_hf = matches!(insn, Insn::Tdpbhf8ps | Insn::Tdphf8ps);
                            // FP8 は固定小数点へ正確に変換し、4 要素積と K 方向の
                            // 和を int128 で求めてから一度だけ FP32 へ丸める。
                            let fix = |x: u8, hf8: bool| -> i64 {
                                let sign = x & 0x80 != 0;
                                let (exp, frac) = if hf8 {
                                    (i32::from((x >> 3) & 0xf), i64::from(x & 7))
                                } else {
                                    (i32::from((x >> 2) & 0x1f), i64::from(x & 3))
                                };
                                let mant = if exp == 0 {
                                    frac
                                } else {
                                    frac | if hf8 { 0x8 } else { 0x4 }
                                };
                                let e_count = if exp == 0 { 0 } else { exp - 1 };
                                let mag = mant << e_count;
                                if sign { -mag } else { mag }
                            };
                            let class = |x: u8, hf8: bool| -> (bool, bool, bool) {
                                let (exp, frac) = if hf8 {
                                    ((x >> 3) & 0xf, x & 7)
                                } else {
                                    ((x >> 2) & 0x1f, x & 3)
                                };
                                if hf8 {
                                    (exp == 0xf && frac == 7, false, exp == 0 && frac == 0)
                                } else {
                                    (
                                        exp == 0x1f && frac != 0,
                                        exp == 0x1f && frac == 0,
                                        exp == 0 && frac == 0,
                                    )
                                }
                            };
                            let int_to_f32 = |x: i128, factor: i32| -> u32 {
                                if x == 0 {
                                    return 0;
                                }
                                let sign = u32::from(x < 0) << 31;
                                let mut mag = x.unsigned_abs();
                                let mut jpos = 126i32;
                                while mag & (1u128 << 126) == 0 {
                                    jpos -= 1;
                                    mag <<= 1;
                                }
                                let sticky = u32::from(mag & ((1u128 << 102) - 1) != 0);
                                let gbit = u32::from(mag & (1u128 << 102) != 0);
                                let lbit = ((mag >> 103) & 1) as u32;
                                let mantissa = (mag >> 103) as u32;
                                let rounded = mantissa + (gbit & (lbit | sticky));
                                let ovf = rounded >> 24;
                                let biased = 127 + jpos - factor + ovf as i32;
                                if biased > 254 {
                                    return sign | 0x7f80_0000;
                                }
                                if biased <= 0 {
                                    return sign;
                                }
                                sign | ((biased as u32) << 23) | (rounded & 0x7f_ffff)
                            };
                            let factor = match (a_hf, b_hf) {
                                (false, false) => 32,
                                (true, true) => 18,
                                _ => 25,
                            };
                            let acc0 = f32::from_le_bytes(st[dcell..dcell + 4].try_into().unwrap());
                            let mut sum = 0i128;
                            let mut nan_in = acc0.is_nan();
                            let mut inf_pos = false;
                            let mut inf_neg = false;
                            for kk in 0..k {
                                let aw = u32::from_le_bytes(
                                    st[tile_cell(st, s1, m) + 4 * kk
                                        ..tile_cell(st, s1, m) + 4 * kk + 4]
                                        .try_into()
                                        .unwrap(),
                                );
                                let bw = u32::from_le_bytes(
                                    st[tile_cell(st, s2, kk) + 4 * n
                                        ..tile_cell(st, s2, kk) + 4 * n + 4]
                                        .try_into()
                                        .unwrap(),
                                );
                                for q in 0..4 {
                                    let av = (aw >> (8 * q)) as u8;
                                    let bv = (bw >> (8 * q)) as u8;
                                    let (an, ai, az) = class(av, a_hf);
                                    let (bn, bi, bz) = class(bv, b_hf);
                                    nan_in |= an || bn || (ai && bz) || (bi && az);
                                    if ai || bi {
                                        let neg = (av ^ bv) & 0x80 != 0;
                                        if neg { inf_neg = true } else { inf_pos = true }
                                    } else {
                                        sum +=
                                            i128::from(fix(av, a_hf)) * i128::from(fix(bv, b_hf));
                                    }
                                }
                            }
                            let r = if nan_in || (inf_pos && inf_neg) {
                                0xffc0_0000u32
                            } else if inf_pos {
                                0x7f80_0000
                            } else if inf_neg {
                                0xff80_0000
                            } else {
                                let tmp = f32::from_bits(int_to_f32(sum, factor));
                                f32_ftz_bits(acc0 + tmp)
                            };
                            st[dcell..dcell + 4].copy_from_slice(&r.to_le_bytes());
                        }
                        Insn::Tdpbssd | Insn::Tdpbsud | Insn::Tdpbusd | Insn::Tdpbuud => {
                            let a_sgn = matches!(insn, Insn::Tdpbssd | Insn::Tdpbsud);
                            let b_sgn = matches!(insn, Insn::Tdpbssd | Insn::Tdpbusd);
                            let mut acc =
                                i32::from_le_bytes(st[dcell..dcell + 4].try_into().unwrap());
                            for kk in 0..k {
                                for q in 0..4 {
                                    let av = st[tile_cell(st, s1, m) + 4 * kk + q];
                                    let bv = st[tile_cell(st, s2, kk) + 4 * n + q];
                                    let a = if a_sgn {
                                        i32::from(av as i8)
                                    } else {
                                        i32::from(av)
                                    };
                                    let b = if b_sgn {
                                        i32::from(bv as i8)
                                    } else {
                                        i32::from(bv)
                                    };
                                    acc = acc.wrapping_add(a * b);
                                }
                            }
                            st[dcell..dcell + 4].copy_from_slice(&acc.to_le_bytes());
                        }
                        Insn::Tdpbf16ps | Insn::Tdpfp16ps => {
                            // 偶数側と奇数側の partial sum を独立に fused
                            // multiply-add で求め、最後に e+o と C を一度ずつ
                            // round-to-nearest で加える。BF16 の denormal 入力は
                            // zero、FP32 側の denormal 結果も zero へ flush する。
                            let mut even = 0.0f32;
                            let mut odd = 0.0f32;
                            for kk in 0..k {
                                let aw = u32::from_le_bytes(
                                    st[tile_cell(st, s1, m) + 4 * kk
                                        ..tile_cell(st, s1, m) + 4 * kk + 4]
                                        .try_into()
                                        .unwrap(),
                                );
                                let bw = u32::from_le_bytes(
                                    st[tile_cell(st, s2, kk) + 4 * n
                                        ..tile_cell(st, s2, kk) + 4 * n + 4]
                                        .try_into()
                                        .unwrap(),
                                );
                                let cvt = |h: u16| {
                                    if insn == Insn::Tdpbf16ps {
                                        if h & 0x7fff != 0 && h & 0x7f80 == 0 {
                                            f32::from_bits(u32::from(h & 0x8000) << 16)
                                        } else {
                                            f32::from_bits(u32::from(h) << 16)
                                        }
                                    } else {
                                        f16_to_f32(h)
                                    }
                                };
                                even = cvt(aw as u16).mul_add(cvt(bw as u16), even);
                                odd = cvt((aw >> 16) as u16).mul_add(cvt((bw >> 16) as u16), odd);
                            }
                            let pair_sum = even + odd;
                            let acc0 = f32::from_le_bytes(st[dcell..dcell + 4].try_into().unwrap());
                            let out = acc0 + pair_sum;
                            let bits = f32_ftz_bits(out);
                            st[dcell..dcell + 4].copy_from_slice(&bits.to_le_bytes());
                        }
                        _ => {
                            // 複素 FP16 も partial sum を2本に分ける。実部は
                            // re*re と (-im)*im、虚部は im*re と re*im を独立に
                            // fused multiply-add し、最後に2本を足してから C へ加える。
                            let mut even = 0.0f32;
                            let mut odd = 0.0f32;
                            for kk in 0..k {
                                let aw = u32::from_le_bytes(
                                    st[tile_cell(st, s1, m) + 4 * kk
                                        ..tile_cell(st, s1, m) + 4 * kk + 4]
                                        .try_into()
                                        .unwrap(),
                                );
                                let bw = u32::from_le_bytes(
                                    st[tile_cell(st, s2, kk) + 4 * n
                                        ..tile_cell(st, s2, kk) + 4 * n + 4]
                                        .try_into()
                                        .unwrap(),
                                );
                                let a_re = f16_to_f32(aw as u16);
                                let a_im = f16_to_f32((aw >> 16) as u16);
                                let b_re = f16_to_f32(bw as u16);
                                let b_im = f16_to_f32((bw >> 16) as u16);
                                if insn == Insn::Tcmmrlfp16ps {
                                    even = a_re.mul_add(b_re, even);
                                    odd = (-a_im).mul_add(b_im, odd);
                                } else {
                                    even = a_im.mul_add(b_re, even);
                                    odd = a_re.mul_add(b_im, odd);
                                }
                            }
                            let pair_sum = even + odd;
                            let acc0 = f32::from_le_bytes(st[dcell..dcell + 4].try_into().unwrap());
                            let out = acc0 + pair_sum;
                            let bits = f32_ftz_bits(out);
                            st[dcell..dcell + 4].copy_from_slice(&bits.to_le_bytes());
                        }
                    }
                }
            }
            // TDP/TCMM も成功時には restart 状態を消費済みとして startRow を戻す。
            st[TILECFG_OFF + 1] = 0;
            Ok(())
        }
    }
}
