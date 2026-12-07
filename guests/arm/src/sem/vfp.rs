// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A32 の VFP 浮動小数点命令とコプロセッサ転送命令である。

use polyisa_sem::{Backend, F32, F64, Flow, W32, W64};

use super::state::{
    DATA_READ, DATA_WRITE, Gpr, RM_RNE, RM_RTZ, a64, bor, cpsr, cpsr_ref, fpscr_ref, inv, k32, k64,
    rd, tpidruro_ref, tpidrurw_ref, unimpl, vfp_ref, wr,
};

// ---- VFP ----

/// S レジスタを生の W32 として読む（n は 0..32、D の半分）。
fn vrs<B: Backend>(b: &mut B, n: u8) -> B::V<W32> {
    let d = b.get(vfp_ref(n >> 1));
    if n & 1 != 0 {
        let __h78 = k64(b, 32);
        let __h79 = b.shr_l(d, __h78);

        b.trunc::<W64, W32>(__h79)
    } else {
        b.trunc::<W64, W32>(d)
    }
}

/// S レジスタを生の W32 で書く。
fn vws<B: Backend>(b: &mut B, n: u8, v: B::V<W32>) {
    let d = b.get(vfp_ref(n >> 1));
    let lo = b.trunc::<W64, W32>(d);
    let __h80 = k64(b, 32);
    let __h81 = b.shr_l(d, __h80);

    let hi = b.trunc::<W64, W32>(__h81);
    let (nl, nh) = if n & 1 != 0 { (lo, v) } else { (v, hi) };
    let nl64 = b.zext::<W32, W64>(nl);
    let nh64 = b.zext::<W32, W64>(nh);
    let __h82 = k64(b, 32);
    let __h83 = b.shl(nh64, __h82);

    let nd = b.or(nl64, __h83);
    b.set(vfp_ref(n >> 1), nd);
}

/// D レジスタを生の W64 として読む。
fn vrd<B: Backend>(b: &mut B, n: u8) -> B::V<W64> {
    b.get(vfp_ref(n & 31))
}

/// D レジスタを生の W64 で書く。
fn vwd<B: Backend>(b: &mut B, n: u8, v: B::V<W64>) {
    b.set(vfp_ref(n & 31), v);
}

/// S を F32 として読む。
fn vrsf<B: Backend>(b: &mut B, n: u8) -> B::V<F32> {
    let __h84 = vrs(b, n);

    b.trunc::<W32, F32>(__h84)
}

/// S を F32 で書く。
fn vwsf<B: Backend>(b: &mut B, n: u8, v: B::V<F32>) {
    let __h85 = b.trunc::<F32, W32>(v);

    vws(b, n, __h85);
}

/// D を F64 として読む。
fn vrdf<B: Backend>(b: &mut B, n: u8) -> B::V<F64> {
    let __h86 = vrd(b, n);

    b.trunc::<W64, F64>(__h86)
}

/// D を F64 で書く。
fn vwdf<B: Backend>(b: &mut B, n: u8, v: B::V<F64>) {
    let __h87 = b.trunc::<F64, W64>(v);

    vwd(b, n, __h87);
}

/// FPSCR の NZCV（bits[31:28]）を cpsr に写す（vmrs apsr_nzcv）。
fn fpscr_to_nzcv<B: Backend>(b: &mut B) {
    let f = b.get(fpscr_ref());
    let __h88 = k32(b, 0xf000_0000);

    let top = b.and(f, __h88);
    let cs = cpsr(b);
    let __h89 = k32(b, 0x0fff_ffff);

    let keep = b.and(cs, __h89);
    let __h90 = b.or(keep, top);

    b.set(cpsr_ref(), __h90);
}

/// FPSCR の NZCV を書く（vcmp）。
fn fpscr_nzcv<B: Backend>(b: &mut B, n: B::B, z: B::B, c: B::B, v: B::B) {
    let f = b.get(fpscr_ref());
    let __h91 = k32(b, 0x0fff_ffff);

    let keep = b.and(f, __h91);
    let __h92 = k32(b, 1 << 31);
    let __h93 = k32(b, 0);

    let n31 = b.select::<W32>(n, __h92, __h93);
    let __h94 = k32(b, 1 << 30);
    let __h95 = k32(b, 0);

    let z30 = b.select::<W32>(z, __h94, __h95);
    let __h96 = k32(b, 1 << 29);
    let __h97 = k32(b, 0);

    let c29 = b.select::<W32>(c, __h96, __h97);
    let __h98 = k32(b, 1 << 28);
    let __h99 = k32(b, 0);

    let v28 = b.select::<W32>(v, __h98, __h99);
    let __h100 = b.or(n31, z30);
    let __h101 = b.or(c29, v28);

    let hi = b.or(__h100, __h101);
    let __h102 = b.or(keep, hi);

    b.set(fpscr_ref(), __h102);
}

/// コプロセッサのロード/ストア領域（110）。
/// VLDR/VSTR（bit24=1）と VLDM/VSTM（PU=01/10）と MCRR/MRRC（1100 010x）。
pub fn cp_ls<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let top8 = (word >> 20) & 0xff;
    let cp = (word >> 8) & 0xf;
    // MCRR/MRRC（1100 0100 / 1100 0101）：vmov dN,rt,rt2。cp=11。
    if matches!(top8, 0xc4 | 0xc5) && cp == 0xb {
        let rt = ((word >> 12) & 0xf) as u8;
        let rt2 = ((word >> 16) & 0xf) as u8;
        let crm = (word & 0xf) as u8;
        let opc1 = ((word >> 4) & 0xf) as u8;
        // Dm の最上位ビットは opc1[1]（opc1[0] は vmov を示す固定ビット）。
        let dn = (((opc1 >> 1) & 1) << 4) | crm;
        if top8 == 0xc4 {
            // mcrr：dN = rt:rt2
            let lo = rd(b, rt, pc);
            let hi = rd(b, rt2, pc);
            let lo64 = b.zext::<W32, W64>(lo);
            let hi64 = b.zext::<W32, W64>(hi);
            let __h103 = k64(b, 32);
            let __h104 = b.shl(hi64, __h103);
            let __h105 = b.or(lo64, __h104);

            vwd(b, dn, __h105);
        } else {
            // mrrc：rt:rt2 = dN
            let v = vrd(b, dn);
            let __h106 = b.trunc::<W64, W32>(v);

            wr(b, rt, __h106);
            let __h107 = k64(b, 32);
            let __h108 = b.shr_l(v, __h107);
            let __h109 = b.trunc::<W64, W32>(__h108);

            wr(b, rt2, __h109);
        }
        return Ok(());
    }
    // VFP は cp10/11 だけ。
    if cp != 0xa && cp != 0xb {
        return Err(unimpl(b));
    }
    let pu = (word >> 23) & 3;
    let d = ((word >> 22) & 1) as u8;
    let w = (word >> 21) & 1 != 0;
    let l = (word >> 20) & 1 != 0;
    let rn = ((word >> 16) & 0xf) as u8;
    let vd = ((word >> 12) & 0xf) as u8;
    let imm8 = word & 0xff;
    let base = rd(b, rn, pc);
    if (word >> 24) & 1 != 0 && !w {
        // VLDR/VSTR：cond 1101 UD0L。bit24=1 かつ bit21=0 が単一転送。
        // U(bit23)=方向、D(bit22)=レジスタ番号の上位ビット。
        let off = k32(b, imm8 << 2);
        let addr = if (word >> 23) & 1 != 0 {
            b.add(base, off)
        } else {
            let n = b.not(off);
            let __h110 = k32(b, 1);
            let __h111 = b.add(n, __h110);

            b.add(base, __h111)
        };
        if cp == 0xa {
            let s = (vd << 1) | d;
            if l {
                let __h112 = a64(b, addr);

                let v = b.load::<W32>(__h112, DATA_READ)?;
                vws(b, s, v);
            } else {
                let v = vrs(b, s);
                let __h113 = a64(b, addr);

                b.store::<W32>(__h113, v, DATA_WRITE)?;
            }
        } else {
            let dd = d << 4 | vd;
            if l {
                let __h114 = a64(b, addr);

                let v = b.load::<W64>(__h114, DATA_READ)?;
                vwd(b, dd, v);
            } else {
                let v = vrd(b, dd);
                let __h115 = a64(b, addr);

                b.store::<W64>(__h115, v, DATA_WRITE)?;
            }
        }
        return Ok(());
    }
    // VLDM/VSTM：PU は 01(IA) または 10(DB)。
    if pu == 0 || pu == 3 {
        return Err(unimpl(b));
    }
    // cp=0xa は S レジスタ（4B）列、cp=0xb は D レジスタ（8B）列。
    // imm8 は S なら個数、D なら個数の 2 倍。
    let count = if cp == 0xa { imm8 } else { imm8 / 2 };
    let step: i64 = if cp == 0xa { 4 } else { 8 };
    let first: i64 = if pu == 1 { 0 } else { -step * i64::from(count) };
    let __h116 = k32(b, first as u32);

    let mut addr = b.add(base, __h116);
    for i in 0..count as u8 {
        if cp == 0xa {
            let s = ((vd << 1) | d) + i;
            let a = a64(b, addr);
            if l {
                let v = b.load::<W32>(a, DATA_READ)?;
                vws(b, s, v);
            } else {
                let v = vrs(b, s);
                b.store::<W32>(a, v, DATA_WRITE)?;
            }
        } else {
            let dd = (d << 4 | vd) + i;
            let a = a64(b, addr);
            if l {
                let v = b.load::<W64>(a, DATA_READ)?;
                vwd(b, dd, v);
            } else {
                let v = vrd(b, dd);
                b.store::<W64>(a, v, DATA_WRITE)?;
            }
        }
        let __h117 = k32(b, step as u32);

        addr = b.add(addr, __h117);
    }
    if w {
        let __h118 = k32(
            b,
            if pu == 1 {
                (step as u32) * count
            } else {
                0u32.wrapping_sub((step as u32) * count)
            },
        );

        let wb = b.add(base, __h118);
        b.set(Gpr(rn).state(), wb);
    }
    Ok(())
}

/// VFP の 3 項積算。op: 0=vmla, 1=vmls, 2=vnmul, 3=vnmla, 4=vnmls。
fn vfp3<B: Backend>(b: &mut B, op: u32, sz: bool, dd: u8, dn: u8, dm: u8) -> Flow<B> {
    if sz {
        let a = vrdf(b, dd);
        let n = vrdf(b, dn);
        let m = vrdf(b, dm);
        let zf = b.konst::<F64>(0);
        let r = match op {
            0 => {
                let p = b.fmul::<F64>(n, m);
                b.fadd::<F64>(a, p)
            }
            1 => {
                let p = b.fmul::<F64>(n, m);
                b.fsub::<F64>(a, p)
            }
            2 => {
                // vnmul: -(n*m)
                let p = b.fmul::<F64>(n, m);
                b.fsub::<F64>(zf, p)
            }
            3 => {
                // vnmla: -d - n*m
                let p = b.fmul::<F64>(n, m);
                let s = b.fsub::<F64>(zf, p);
                b.fsub::<F64>(s, a)
            }
            _ => {
                // vnmls: n*m - d
                let p = b.fmul::<F64>(n, m);
                b.fsub::<F64>(p, a)
            }
        };
        vwdf(b, dd, r);
    } else {
        let a = vrsf(b, dd);
        let n = vrsf(b, dn);
        let m = vrsf(b, dm);
        let zf = b.konst::<F32>(0);
        let r = match op {
            0 => {
                let p = b.fmul::<F32>(n, m);
                b.fadd::<F32>(a, p)
            }
            1 => {
                let p = b.fmul::<F32>(n, m);
                b.fsub::<F32>(a, p)
            }
            2 => {
                let p = b.fmul::<F32>(n, m);
                b.fsub::<F32>(zf, p)
            }
            3 => {
                let p = b.fmul::<F32>(n, m);
                let s = b.fsub::<F32>(zf, p);
                b.fsub::<F32>(s, a)
            }
            _ => {
                let p = b.fmul::<F32>(n, m);
                b.fsub::<F32>(p, a)
            }
        };
        vwsf(b, dd, r);
    }
    Ok(())
}

/// VFP の 2 項演算。op: 0=vadd, 1=vsub, 2=vmul, 3=vdiv。
fn vfp2op<B: Backend>(b: &mut B, op: u32, sz: bool, dd: u8, dn: u8, dm: u8) -> Flow<B> {
    if sz {
        let n = vrdf(b, dn);
        let m = vrdf(b, dm);
        let r = match op {
            0 => b.fadd::<F64>(n, m),
            1 => b.fsub::<F64>(n, m),
            2 => b.fmul::<F64>(n, m),
            _ => b.fdiv::<F64>(n, m),
        };
        vwdf(b, dd, r);
    } else {
        let n = vrsf(b, dn);
        let m = vrsf(b, dm);
        let r = match op {
            0 => b.fadd::<F32>(n, m),
            1 => b.fsub::<F32>(n, m),
            2 => b.fmul::<F32>(n, m),
            _ => b.fdiv::<F32>(n, m),
        };
        vwsf(b, dd, r);
    }
    Ok(())
}

/// VFP の比較（vcmp/vcmpe）。`zero_op` は #0.0 との比較。
fn vcmp<B: Backend>(b: &mut B, sz: bool, dn: u8, dm: u8, zero_op: bool) -> Flow<B> {
    if sz {
        let a = vrdf(b, dn);
        let m = if zero_op {
            b.konst::<F64>(0)
        } else {
            vrdf(b, dm)
        };
        let eq = b.feq::<F64>(a, m);
        let lt = b.flt::<F64>(a, m);
        let __h119 = inv(b, lt);

        let ge = bor(b, eq, __h119);
        let __h120 = b.feq::<F64>(a, a);

        // unordered: !(eq | lt | ge)。ge = !lt（NaN では lt 偽・ge 真）なので
        // unordered は「a<m の偽」では分からない。素直に NaN を見る：
        // unordered <=> !(a==a) || !(m==m)。
        let a_nan = inv(b, __h120);
        let __h121 = b.feq::<F64>(m, m);

        let m_nan = inv(b, __h121);
        let un = bor(b, a_nan, m_nan);
        let n = lt;
        let z = eq;
        // C = !(a<m)（unordered でも 1：ARM の定義どおり）。
        let c = inv(b, lt);
        let v = un;
        let _ = ge;
        fpscr_nzcv(b, n, z, c, v);
    } else {
        let a = vrsf(b, dn);
        let m = if zero_op {
            b.konst::<F32>(0)
        } else {
            vrsf(b, dm)
        };
        let eq = b.feq::<F32>(a, m);
        let lt = b.flt::<F32>(a, m);
        let __h122 = b.feq::<F32>(a, a);

        let a_nan = inv(b, __h122);
        let __h123 = b.feq::<F32>(m, m);

        let m_nan = inv(b, __h123);
        let un = bor(b, a_nan, m_nan);
        let n = lt;
        let z = eq;
        let c = inv(b, lt);
        let v = un;
        fpscr_nzcv(b, n, z, c, v);
    }
    Ok(())
}

/// VFP の浮動小数点即値（8 ビット形式）。f32/f64 とも同じ展開構造。
/// imm8 = a b c d e f g h → 値 = (a?-1:1) * (16 + bcdefg) / 16 * 2^e、
/// e は符号化の 3 ビット部（-3..4）。
fn vfp_imm(imm: u8, sz: bool) -> u64 {
    let i = u64::from(imm);
    let s = i >> 7;
    // ARM の vfp_expand_imm：exp = NOT(bit6) を最上位に。
    // f32: imm32 = (a<<31) | (not(b)<<30) | (b<<29) | (b<<28) | (b<<27)
    //             | (b<<26) | (b<<25) | (b<<24) | (b<<23)
    //             | (c..h << 19)。
    // f64: imm64 = (a<<63) | (not(b)<<62) | (b<<61..53) | (c..h << 48)。
    let b6 = (i >> 6) & 1;
    let nb = b6 ^ 1;
    let frac = i & 0x3f;
    if sz {
        let e = (nb << 10) | (b6 * 0b11_1111_1111);
        (s << 63) | (e << 52) | (frac << 48)
    } else {
        let e = (nb << 7) | (b6 * 0b111_1111);
        (s << 31) | (e << 23) | (frac << 19)
    }
}

/// VFP2（1110 1D11 …）の単項・比較・変換・即値。
fn vfp2<B: Backend>(b: &mut B, word: u32, _pc: u64, sz: bool, dd: u8, dm: u8) -> Flow<B> {
    let opc = (word >> 16) & 0xf;
    let b64 = (word >> 4) & 0xf;
    // vmov 即値：bits[7:4]==0。
    if b64 == 0 {
        let imm8 = (((word >> 16) & 0xf) << 4) | (word & 0xf);
        let v = vfp_imm(imm8 as u8, sz);
        if sz {
            let __h124 = k64(b, v);

            vwd(b, dd, __h124);
        } else {
            let __h125 = k32(b, v as u32);

            vws(b, dd, __h125);
        }
        return Ok(());
    }
    // bits[7:4] は `o1 M 0`（bit4 は MCR/MRC 判定で 0 済み）。bit7 は
    // サブオペコード（E フラグ等）、bit5 は M（Dm の下位）。bit0 に
    // 来る bit4 は常に 0 なので 0b0001 系パターンはあり得ない。
    match (opc, b64 & 0b1011) {
        // vmov レジスタ（opc=0、bit7=0）
        (0, 0b0000 | 0b0010) => {
            if sz {
                let v = vrd(b, dm);
                vwd(b, dd, v);
            } else {
                let v = vrs(b, dm);
                vws(b, dd, v);
            }
        }
        // vabs（opc=0、bit7=1）
        (0, 0b1000 | 0b1010) => {
            if sz {
                let v = vrd(b, dm);
                let __h126 = k64(b, 0x7fff_ffff_ffff_ffff);
                let __h127 = b.and(v, __h126);

                vwd(b, dd, __h127);
            } else {
                let v = vrs(b, dm);
                let __h128 = k32(b, 0x7fff_ffff);
                let __h129 = b.and(v, __h128);

                vws(b, dd, __h129);
            }
        }
        // vneg（opc=1、bit7=0）
        (1, 0b0000 | 0b0010) => {
            if sz {
                let v = vrd(b, dm);
                let __h130 = k64(b, 1 << 63);
                let __h131 = b.xor(v, __h130);

                vwd(b, dd, __h131);
            } else {
                let v = vrs(b, dm);
                let __h132 = k32(b, 1 << 31);
                let __h133 = b.xor(v, __h132);

                vws(b, dd, __h133);
            }
        }
        // vsqrt（opc=1、bit7=1）
        (1, 0b1000 | 0b1010) => {
            if sz {
                let __h134 = vrdf(b, dm);

                let r = b.fsqrt::<F64>(__h134);
                vwdf(b, dd, r);
            } else {
                let __h135 = vrsf(b, dm);

                let r = b.fsqrt::<F32>(__h135);
                vwsf(b, dd, r);
            }
        }
        // vcmp（reg）（opc=4、bit7=0）と vcmpe（bit7=1）。例外動作の
        // 違い（exact）は単一スレッド解釈では区別しない。
        (4, 0b0000 | 0b0010 | 0b1000 | 0b1010) => vcmp(b, sz, dd, dm, false)?,
        // vcmp/vcmpe（#0）（opc=5）
        (5, 0b0000 | 0b0010 | 0b1000 | 0b1010) => vcmp(b, sz, dd, dm, true)?,
        // vcvt f<->f（opc=7、bit7=1）。変換元は sz クラス、変換先は
        // 反対クラスなので番号付けも反対になる。
        (7, 0b1000 | 0b1010) => {
            let vd_f = ((word >> 12) & 0xf) as u8;
            let d_f = ((word >> 22) & 1) as u8;
            let vm_f = (word & 0xf) as u8;
            let m_f = ((word >> 5) & 1) as u8;
            if sz {
                // f64 -> f32：src=D (m<<4|vm)、dst=S (vd<<1|d)。
                let src = (m_f << 4) | vm_f;
                let dst = (vd_f << 1) | d_f;
                let v = vrdf(b, src);
                let r = b.fcvt_ff::<F64, F32>(v, RM_RNE);
                vwsf(b, dst, r);
            } else {
                // f32 -> f64：src=S (vm<<1|m)、dst=D (d<<4|vd)。
                let src = (vm_f << 1) | m_f;
                let dst = (d_f << 4) | vd_f;
                let v = vrsf(b, src);
                let r = b.fcvt_ff::<F32, F64>(v, RM_RNE);
                vwdf(b, dst, r);
            }
        }
        // vcvt int->float（opc=8）。ソースは常に S レジスタの
        // 生ビットなので、sz に関わらず S 番号付け。
        (8, _) => {
            let m_bit = ((word >> 5) & 1) as u8;
            let dm_s = (((word & 0xf) as u8) << 1) | m_bit;
            let src = vrs(b, dm_s);
            let sgn = b64 & 0b1000 != 0;
            if sz {
                let r = if sgn {
                    b.fcvt_from_s32::<F64>(src, RM_RNE)
                } else {
                    b.fcvt_from_u32::<F64>(src, RM_RNE)
                };
                vwdf(b, dd, r);
            } else {
                let r = if sgn {
                    b.fcvt_from_s32::<F32>(src, RM_RNE)
                } else {
                    b.fcvt_from_u32::<F32>(src, RM_RNE)
                };
                vwsf(b, dd, r);
            }
        }
        // vcvt float->int（opc=c/d）。デスティネーションは常に
        // S レジスタなので、sz に関わらず S 番号付け。
        (0xc | 0xd, _) => {
            let d_bit = ((word >> 22) & 1) as u8;
            let dd_s = ((((word >> 12) & 0xf) as u8) << 1) | d_bit;
            let sgn = opc & 1 != 0;
            // bit7=0 → vcvtr（零方向）、bit7=1 → vcvt（FPSCR 丸め。RNE で近似）。
            let rm = if b64 & 0b1000 != 0 { RM_RNE } else { RM_RTZ };
            if sz {
                let v = vrdf(b, dm);
                let r = if sgn {
                    b.fcvt_s32::<F64>(v, rm)
                } else {
                    b.fcvt_u32::<F64>(v, rm)
                };
                vws(b, dd_s, r);
            } else {
                let v = vrsf(b, dm);
                let r = if sgn {
                    b.fcvt_s32::<F32>(v, rm)
                } else {
                    b.fcvt_u32::<F32>(v, rm)
                };
                vws(b, dd_s, r);
            }
        }
        _ => return Err(unimpl(b)),
    }
    Ok(())
}

/// VFP のデータ処理と転送（1110 領域）。
pub fn cp_dp<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let cp = (word >> 8) & 0xf;
    if (word >> 4) & 1 != 0 {
        // MCR/MRC（bit4=1）。
        let opc1 = (word >> 21) & 7;
        let l = (word >> 20) & 1 != 0;
        let crn = ((word >> 16) & 0xf) as u8;
        let rt = ((word >> 12) & 0xf) as u8;
        let opc2 = (word >> 5) & 7;
        let crm = (word & 0xf) as u8;
        return mcr_mrc(b, pc, cp, opc1, l, crn, rt, opc2, crm);
    }
    // CDP・VFP データ処理。cp は 10(s)/11(d)。
    if cp != 0xa && cp != 0xb {
        return Err(unimpl(b));
    }
    let sz = cp == 0xb;
    let d = ((word >> 22) & 1) as u8;
    let n = ((word >> 7) & 1) as u8;
    let m = ((word >> 5) & 1) as u8;
    let dd = if sz {
        (d << 4) | ((word >> 12) & 0xf) as u8
    } else {
        (((word >> 12) & 0xf) as u8) << 1 | d
    };
    let dn = if sz {
        (n << 4) | ((word >> 16) & 0xf) as u8
    } else {
        (((word >> 16) & 0xf) as u8) << 1 | n
    };
    let dm = if sz {
        (m << 4) | (word & 0xf) as u8
    } else {
        ((word & 0xf) as u8) << 1 | m
    };
    let top4 = (word >> 20) & 0xf;
    // VFP2 面（1110 1D11…、bits[23:20]=1101 系）。
    if (word >> 23) & 1 != 0 && top4 & 0b1011 == 0b1011 {
        return vfp2(b, word, pc, sz, dd, dm);
    }
    // 3 項と 2 項。bit6 が op の一部。
    match (top4, (word >> 6) & 1) {
        (0, 0) => vfp3(b, 0, sz, dd, dn, dm),   // vmla
        (0, 1) => vfp3(b, 1, sz, dd, dn, dm),   // vmls
        (1, 0) => vfp3(b, 4, sz, dd, dn, dm),   // vnmls
        (1, 1) => vfp3(b, 3, sz, dd, dn, dm),   // vnmla
        (2, 0) => vfp2op(b, 2, sz, dd, dn, dm), // vmul
        (2, 1) => vfp3(b, 2, sz, dd, dn, dm),   // vnmul
        (3, 0) => vfp2op(b, 0, sz, dd, dn, dm), // vadd
        (3, 1) => vfp2op(b, 1, sz, dd, dn, dm), // vsub
        (8, _) => vfp2op(b, 3, sz, dd, dn, dm), // vdiv
        _ => Err(unimpl(b)),
    }
}

/// MCR/MRC。VFP の単一転送（opc1=0）、VMRS/VMSR（opc1=7）、p15（TLS）。
#[allow(clippy::too_many_arguments)]
fn mcr_mrc<B: Backend>(
    b: &mut B,
    pc: u64,
    cp: u32,
    opc1: u32,
    l: bool,
    crn: u8,
    rt: u8,
    opc2: u32,
    crm: u8,
) -> Flow<B> {
    match cp {
        // VFP 単一転送：opc1=0 は S レジスタ、g=1 は vmov sN,rt。
        0xa | 0xb if opc1 == 0 => {
            let sn = (crn << 1) | ((opc2 >> 2) & 1) as u8;
            if l {
                let v = vrs(b, sn);
                wr(b, rt, v);
            } else {
                let v = rd(b, rt, pc);
                vws(b, sn, v);
            }
            Ok(())
        }
        // VMRS/VMSR：opc1=7。crn で VFP システムレジスタを選ぶ。
        0xa | 0xb if opc1 == 7 => {
            if l {
                match crn {
                    // FPSCR。Rt=15 は APSR_nzcv（cpsr へ書く）。
                    1 => {
                        if rt == 15 {
                            fpscr_to_nzcv(b);
                        } else {
                            let v = b.get(fpscr_ref());
                            wr(b, rt, v);
                        }
                    }
                    // FPEXC/FPSID/MVFR 系はゼロを返す簡易実装。
                    _ => {
                        let __h136 = k32(b, 0);

                        wr(b, rt, __h136);
                    }
                }
            } else if crn == 1 {
                let v = rd(b, rt, pc);
                b.set(fpscr_ref(), v);
            }
            Ok(())
        }
        // p15：TLS（c13,c0）だけ本物、バリア系は no-op。
        0xf => {
            if opc1 == 0 && crn == 13 && crm == 0 && (opc2 == 2 || opc2 == 3) {
                if l {
                    let v = b.get(if opc2 == 2 {
                        tpidrurw_ref()
                    } else {
                        tpidruro_ref()
                    });
                    wr(b, rt, v);
                } else {
                    let v = rd(b, rt, pc);
                    if opc2 == 2 {
                        b.set(tpidrurw_ref(), v);
                    } else {
                        b.set(tpidruro_ref(), v);
                    }
                }
            }
            // c7/c15 のバリア・キャッシュ操作は no-op。
            Ok(())
        }
        _ => Err(unimpl(b)),
    }
}
