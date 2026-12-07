// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS64 と Release 6 の 64 ビット算術・シフト・バイト/ビット操作・PC 相対命令である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::state::{
    Gpr, const_w64, div_zero_writes_zero_ref, hi_ref, lo_ref, raise_trap, read, sext32, write,
};

// ---- MIPS64 ----

/// DADDU rd,rs,rt。
pub fn daddu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let v = b.add::<W64>(x, y);
    write(b, rd, v);
    Ok(())
}

/// DSUBU rd,rs,rt。
pub fn dsubu<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let v = b.sub::<W64>(x, y);
    write(b, rd, v);
    Ok(())
}

/// DADD rd,rs,rt。64 ビットの符号付き溢れはトラップ。
pub fn dadd<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let s = b.add::<W64>(x, y);
    doverflow(b, x, y, s, false)?;
    write(b, rd, s);
    Ok(())
}

/// DSUB rd,rs,rt。
pub fn dsub<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let d = b.sub::<W64>(x, y);
    doverflow(b, x, y, d, true)?;
    write(b, rd, d);
    Ok(())
}

fn doverflow<B: Backend>(
    b: &mut B,
    x: B::V<W64>,
    y: B::V<W64>,
    r: B::V<W64>,
    sub: bool,
) -> Flow<B> {
    let sign = b.konst::<W64>(0x8000_0000_0000_0000);
    let sx = b.and::<W64>(x, sign);
    let sy = b.and::<W64>(y, sign);
    let ss = b.and::<W64>(r, sign);
    let pre = if sub {
        b.cmp::<W64>(Cmp::Ne, sx, sy)
    } else {
        b.cmp::<W64>(Cmp::Eq, sx, sy)
    };
    let post = b.cmp::<W64>(Cmp::Ne, sx, ss);
    b.if_then(pre, |b| {
        b.if_then(post, |b| raise_trap(b))?;
        Ok(())
    })
}

/// DADDIU rt,rs,imm。
pub fn daddiu<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32) -> Flow<B> {
    let x = read(b, rs);
    let y = b.konst::<W64>(imm as i64 as u64);
    let v = b.add::<W64>(x, y);
    write(b, rt, v);
    Ok(())
}

/// DMULT rs,rt。HI<-上位、LO<-下位。
pub fn dmult<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let lo = b.mul::<W64>(x, y);
    let hi = b.mulh::<W64>(x, y);
    b.set(hi_ref(), hi);
    b.set(lo_ref(), lo);
    Ok(())
}

/// DMULTU。
pub fn dmultu<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let lo = b.mul::<W64>(x, y);
    let hi = b.mulhu::<W64>(x, y);
    b.set(hi_ref(), hi);
    b.set(lo_ref(), lo);
    Ok(())
}

/// DDIV rs,rt。LO<-商、HI<-剰余。0 除算は div_zero_writes_zero に従う。
pub fn ddiv<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    ddiv_inner(b, rs, rt, false)
}

/// DDIVU。
pub fn ddivu<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr) -> Flow<B> {
    ddiv_inner(b, rs, rt, true)
}

fn ddiv_inner<B: Backend>(b: &mut B, rs: Gpr, rt: Gpr, unsigned: bool) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let zero = b.konst::<W64>(0);
    let dz = b.cmp::<W64>(Cmp::Eq, y, zero);
    b.if_then(dz, |b| {
        let flag: B::V<W64> = b.get(div_zero_writes_zero_ref());
        let z0 = b.konst::<W64>(0);
        let nz = b.cmp::<W64>(Cmp::Ne, flag, z0);
        b.if_then(nz, |b| {
            let z = b.konst::<W64>(0);
            b.set(hi_ref(), z);
            b.set(lo_ref(), z);
            Ok(())
        })
    })?;
    let nz = b.cmp::<W64>(Cmp::Ne, y, zero);
    b.if_then(nz, |b| {
        let (q, r) = if unsigned {
            (b.udiv::<W64>(x, y), b.urem::<W64>(x, y))
        } else {
            (b.sdiv::<W64>(x, y), b.srem::<W64>(x, y))
        };
        b.set(lo_ref(), q);
        b.set(hi_ref(), r);
        Ok(())
    })
}

/// DSLL rd,rt,sa。
pub fn dsll<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, sa: u32) -> Flow<B> {
    dshift_imm(b, rd, rt, sa, Shift::Left)
}

/// DSRL rd,rt,sa。
pub fn dsrl<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, sa: u32) -> Flow<B> {
    dshift_imm(b, rd, rt, sa, Shift::RightL)
}

/// DSRA rd,rt,sa。
pub fn dsra<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, sa: u32) -> Flow<B> {
    dshift_imm(b, rd, rt, sa, Shift::RightA)
}

/// DSLL32 rd,rt,sa（sa+32）。
pub fn dsll32<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, sa: u32) -> Flow<B> {
    dshift_imm(b, rd, rt, sa + 32, Shift::Left)
}

/// DSRL32 rd,rt,sa。
pub fn dsrl32<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, sa: u32) -> Flow<B> {
    dshift_imm(b, rd, rt, sa + 32, Shift::RightL)
}

/// DSRA32 rd,rt,sa。
pub fn dsra32<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, sa: u32) -> Flow<B> {
    dshift_imm(b, rd, rt, sa + 32, Shift::RightA)
}

/// DSLLV rd,rt,rs。
pub fn dsllv<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, rs: Gpr) -> Flow<B> {
    dshift_var(b, rd, rt, rs, Shift::Left)
}

/// DSRLV。
pub fn dsrlv<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, rs: Gpr) -> Flow<B> {
    dshift_var(b, rd, rt, rs, Shift::RightL)
}

/// DSRAV。
pub fn dsrav<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, rs: Gpr) -> Flow<B> {
    dshift_var(b, rd, rt, rs, Shift::RightA)
}

enum Shift {
    Left,
    RightL,
    RightA,
}

fn dshift_imm<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, sa: u32, dir: Shift) -> Flow<B> {
    let v = read(b, rt);
    let n = b.konst::<W64>(u64::from(sa));
    let r = match dir {
        Shift::Left => b.shl::<W64>(v, n),
        Shift::RightL => b.shr_l::<W64>(v, n),
        Shift::RightA => b.shr_a::<W64>(v, n),
    };
    write(b, rd, r);
    Ok(())
}

fn dshift_var<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr, rs: Gpr, dir: Shift) -> Flow<B> {
    let v = read(b, rt);
    let s = read(b, rs);
    let m = b.konst::<W64>(63);
    let n = b.and::<W64>(s, m);
    let r = match dir {
        Shift::Left => b.shl::<W64>(v, n),
        Shift::RightL => b.shr_l::<W64>(v, n),
        Shift::RightA => b.shr_a::<W64>(v, n),
    };
    write(b, rd, r);
    Ok(())
}

/// DEXT rt,rs,pos,size。
pub fn dext<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, lsb: u32, msbd: u32) -> Flow<B> {
    let size = u64::from(msbd) + 1;
    let mask: u64 = if size >= 64 {
        u64::MAX
    } else {
        (1u64 << size) - 1
    };
    let v = read(b, rs);
    let n = b.konst::<W64>(u64::from(lsb));
    let sh = b.shr_l::<W64>(v, n);
    let mk = b.konst::<W64>(mask);
    let m = b.and::<W64>(sh, mk);
    write(b, rt, m);
    Ok(())
}

/// DINS rt,rs,pos,size。
pub fn dins<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, lsb: u32, msb: u32) -> Flow<B> {
    let size = u64::from(msb) + 1 - u64::from(lsb);
    let mask: u64 = if size >= 64 {
        u64::MAX
    } else {
        (1u64 << size) - 1
    };
    let src = read(b, rs);
    let mk = b.konst::<W64>(mask);
    let field = b.and::<W64>(src, mk);
    let n = b.konst::<W64>(u64::from(lsb));
    let shifted = b.shl::<W64>(field, n);
    let keep: u64 = !(mask << lsb);
    let old = read(b, rt);
    let kk = b.konst::<W64>(keep);
    let kept = b.and::<W64>(old, kk);
    let merged = b.or::<W64>(kept, shifted);
    write(b, rt, merged);
    Ok(())
}

/// DSBH rd,rt。各半語内のバイトを入れ替える。
pub fn dsbh<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr) -> Flow<B> {
    let v = read(b, rt);
    let m = b.konst::<W64>(0x00ff_00ff_00ff_00ff);
    let k8 = b.konst::<W64>(8);
    let lo = b.and::<W64>(v, m);
    let up = b.shl::<W64>(lo, k8);
    let down = b.shr_l::<W64>(v, k8);
    let dn = b.and::<W64>(down, m);
    let r = b.or::<W64>(up, dn);
    write(b, rd, r);
    Ok(())
}

/// DSHD rd,rt。各 32 ビット語内で半語を入れ替える。
pub fn dshd<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr) -> Flow<B> {
    let v = read(b, rt);
    let m = b.konst::<W64>(0x0000_ffff_0000_ffff);
    let k16 = b.konst::<W64>(16);
    let lo = b.and::<W64>(v, m);
    let up = b.shl::<W64>(lo, k16);
    let down = b.shr_l::<W64>(v, k16);
    let dn = b.and::<W64>(down, m);
    let r = b.or::<W64>(up, dn);
    write(b, rd, r);
    Ok(())
}

/// LSA rd,rs,rt,sa。rd <- (rs << sa) + rt。sa は実シフト量（符号化値+1 は呼び出し側）。
pub fn lsa<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr, sa: u32) -> Flow<B> {
    let x = read(b, rs);
    let n = b.konst::<W64>(u64::from(sa));
    let sh = b.shl::<W64>(x, n);
    let y = read(b, rt);
    let v = b.add::<W64>(sh, y);
    let z = sext32(b, v);
    write(b, rd, z);
    Ok(())
}

/// DLSA。
pub fn dlsa<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr, sa: u32) -> Flow<B> {
    let x = read(b, rs);
    let n = b.konst::<W64>(u64::from(sa));
    let sh = b.shl::<W64>(x, n);
    let y = read(b, rt);
    let v = b.add::<W64>(sh, y);
    write(b, rd, v);
    Ok(())
}

/// AUIPC rd,imm16。rd <- pc + (imm16 << 16)。
pub fn auipc<B: Backend>(b: &mut B, rd: Gpr, imm: i32, pc: u64) -> Flow<B> {
    let off = (imm as i64 as u64) << 16;
    let a = const_w64(b, pc.wrapping_add(off));
    let z = sext32(b, a);
    write(b, rd, z);
    Ok(())
}

/// ALUIPC rd,imm16。rd <- (pc + (imm16 << 16)) & ~0xffff。
pub fn aluipc<B: Backend>(b: &mut B, rd: Gpr, imm: i32, pc: u64) -> Flow<B> {
    let off = (imm as i64 as u64) << 16;
    let a = pc.wrapping_add(off) & !0xffffu64;
    let v = const_w64(b, a);
    let z = sext32(b, v);
    write(b, rd, z);
    Ok(())
}

/// ADDIUPC rd,imm19。rd <- pc + (imm19 << 2)。
pub fn addiupc<B: Backend>(b: &mut B, rd: Gpr, imm: i32, pc: u64) -> Flow<B> {
    let off = (imm as i64 as u64) << 2;
    let a = const_w64(b, pc.wrapping_add(off));
    let z = sext32(b, a);
    write(b, rd, z);
    Ok(())
}

/// ALIGN rd,rs,rt,bp。{rs:rt} を右に 8*bp シフトし下位 32 ビットを取る。bp=0 は rd<-rt。
pub fn align<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr, bp: u32) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    if bp == 0 {
        let z = sext32(b, y);
        write(b, rd, z);
        return Ok(());
    }
    let k = u64::from(bp) * 8;
    let n1 = b.konst::<W64>(k);
    let down = b.shr_l::<W64>(y, n1);
    let n2 = b.konst::<W64>(32 - k);
    let up = b.shl::<W64>(x, n2);
    let v = b.or::<W64>(down, up);
    let z = sext32(b, v);
    write(b, rd, z);
    Ok(())
}

/// DALIGN rd,rs,rt,bp。{rs:rt} を右に 8*bp シフトし下位 64 ビットを取る。bp=0 は rd<-rt。
pub fn dalign<B: Backend>(b: &mut B, rd: Gpr, rs: Gpr, rt: Gpr, bp: u32) -> Flow<B> {
    let x = read(b, rs);
    let y = read(b, rt);
    let bp = bp & 7;
    if bp == 0 {
        write(b, rd, y);
        return Ok(());
    }
    let k = u64::from(bp) * 8;
    let n1 = b.konst::<W64>(k);
    let down = b.shr_l::<W64>(y, n1);
    let n2 = b.konst::<W64>(64 - k);
    let up = b.shl::<W64>(x, n2);
    let v = b.or::<W64>(down, up);
    write(b, rd, v);
    Ok(())
}

/// BITSWAP rd,rt。各バイト内のビット順を反転する。
pub fn bitswap<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr) -> Flow<B> {
    let v = read(b, rt);
    let w: B::V<W32> = b.trunc::<W64, W32>(v);
    let r = bswap_bits32(b, w);
    let z = b.sext::<W32, W64>(r);
    write(b, rd, z);
    Ok(())
}

/// DBITSWAP。
pub fn dbitswap<B: Backend>(b: &mut B, rd: Gpr, rt: Gpr) -> Flow<B> {
    let v = read(b, rt);
    let lo: B::V<W32> = b.trunc::<W64, W32>(v);
    let k32 = b.konst::<W64>(32);
    let hv = b.shr_l::<W64>(v, k32);
    let hi: B::V<W32> = b.trunc::<W64, W32>(hv);
    let l = bswap_bits32(b, lo);
    let h = bswap_bits32(b, hi);
    let lz = b.zext::<W32, W64>(l);
    let hz = b.zext::<W32, W64>(h);
    let hs = b.shl::<W64>(hz, k32);
    let r = b.or::<W64>(hs, lz);
    write(b, rd, r);
    Ok(())
}

fn bswap_bits32<B: Backend>(b: &mut B, w: B::V<W32>) -> B::V<W32> {
    let m1 = b.konst::<W32>(0x5555_5555);
    let m2 = b.konst::<W32>(0x3333_3333);
    let m4 = b.konst::<W32>(0x0f0f_0f0f);
    let k1 = b.konst::<W32>(1);
    let k2 = b.konst::<W32>(2);
    let k4 = b.konst::<W32>(4);
    let a1 = b.and::<W32>(w, m1);
    let a2 = b.shl::<W32>(a1, k1);
    let n1 = b.not::<W32>(m1);
    let a3 = b.and::<W32>(w, n1);
    let a4 = b.shr_l::<W32>(a3, k1);
    let a = b.or::<W32>(a2, a4);
    let c1 = b.and::<W32>(a, m2);
    let c2 = b.shl::<W32>(c1, k2);
    let n2 = b.not::<W32>(m2);
    let c3 = b.and::<W32>(a, n2);
    let c4 = b.shr_l::<W32>(c3, k2);
    let c = b.or::<W32>(c2, c4);
    let e1 = b.and::<W32>(c, m4);
    let e2 = b.shl::<W32>(e1, k4);
    let n3 = b.not::<W32>(m4);
    let e3 = b.and::<W32>(c, n3);
    let e4 = b.shr_l::<W32>(e3, k4);
    b.or::<W32>(e2, e4)
}

/// DADDI rt,rs,imm。64 ビットの符号付き溢れはトラップ。
pub fn daddi<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32) -> Flow<B> {
    let x = read(b, rs);
    let y = b.konst::<W64>(imm as i64 as u64);
    let s = b.add::<W64>(x, y);
    doverflow(b, x, y, s, false)?;
    write(b, rt, s);
    Ok(())
}

/// AUI rt,rs,imm。rt = sext32(rs + sext(imm)<<16)。
pub fn aui<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32) -> Flow<B> {
    let x = read(b, rs);
    let y = b.konst::<W64>(((imm as i64) << 16) as u64);
    let s = b.add::<W64>(x, y);
    let s = sext32(b, s);
    write(b, rt, s);
    Ok(())
}

/// DAUI rt,rs,imm。rt = rs + sext(imm)<<16（64 ビット）。
pub fn daui<B: Backend>(b: &mut B, rt: Gpr, rs: Gpr, imm: i32) -> Flow<B> {
    let x = read(b, rs);
    let y = b.konst::<W64>(((imm as i64) << 16) as u64);
    let s = b.add::<W64>(x, y);
    write(b, rt, s);
    Ok(())
}

/// DAHI rs,imm。rs += sext(imm)<<32。
pub fn dahi<B: Backend>(b: &mut B, rs: Gpr, imm: i32) -> Flow<B> {
    let x = read(b, rs);
    let y = b.konst::<W64>(((imm as i64) << 32) as u64);
    let s = b.add::<W64>(x, y);
    write(b, rs, s);
    Ok(())
}

/// DATI rs,imm。rs += sext(imm)<<48。
pub fn dati<B: Backend>(b: &mut B, rs: Gpr, imm: i32) -> Flow<B> {
    let x = read(b, rs);
    let y = b.konst::<W64>(((imm as i64) << 48) as u64);
    let s = b.add::<W64>(x, y);
    write(b, rs, s);
    Ok(())
}

/// SYNCI。命令キャッシュの同期ヒント。ユーザモードでは何もしない。
pub fn synci<B: Backend>(_b: &mut B, _rs: Gpr, _imm: i32) -> Flow<B> {
    Ok(())
}
