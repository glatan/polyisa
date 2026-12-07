// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 条件付き転送命令（CMOVcc）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::flags::{cf_num, read_cf, read_of, read_pf, read_sf, read_zf, zf_num};
use super::state::{DATA_READ, Gpr, clear_hi, eff_addr, eff_addr32, read, read64, write, write64};

/// CMOVB r32, r/m32。CF=1 なら src を dst に移す。
pub fn cmovb_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = read_cf(b);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVNE r32, r/m32。ZF=0 なら src を dst に移す。
pub fn cmovne_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVE r32, r/m32。ZF=1 なら src を dst に移す。
pub fn cmove_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = read_zf(b);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVNS r32, r/m32。SF=0 なら src を dst に移す。
pub fn cmovns_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = {
        let sf = read_sf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(sf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVBE r32, r/m32。CF=1 または ZF=1 なら src を dst に移す。
pub fn cmovbe_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVBE r32, m32 [base]。CF=1 または ZF=1 なら mem32 を dst に移す。
pub fn cmovbe_r32_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVBE r64, m64 [base]。CF=1 または ZF=1 なら mem64 を dst に移す。
pub fn cmovbe_r64_memnd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVBE r32, m32 [base+disp8]。CF=1 または ZF=1 なら mem32 を dst に移す。
pub fn cmovbe_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVBE r64, r/m64。CF=1 または ZF=1 なら src を dst に移す（REX.W）。
pub fn cmovbe_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVBE r64, m64 [base+disp8]。CF=1 または ZF=1 なら mem64 を dst に移す。
pub fn cmovbe_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVBE r64, m64 SIB+disp8 (no_index)。CF か ZF なら mem64 を dst に移す。
pub fn cmovbe_r64_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    cmovbe_r64_mem8(b, dst, base, disp)
}

/// CMOVBE r32, m32 SIB+disp8 (no_index)。
pub fn cmovbe_r32_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    cmovbe_r32_mem8(b, dst, base, disp)
}

/// CMOVA r32, r/m32。CF=0 かつ ZF=0 なら src を dst に移す。
pub fn cmova_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Eq, either, zero);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVA r64, r/m64。CF=0 かつ ZF=0 なら src を dst に移す（REX.W）。
pub fn cmova_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Eq, either, zero);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVAE r32, r/m32。CF=0 なら src を dst に移す。
pub fn cmovae_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = {
        let cf = read_cf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(cf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVAE r64, r/m64。CF=0 なら src を dst に移す（REX.W）。
pub fn cmovae_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = {
        let cf = read_cf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(cf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVAE r64, m64 [base+disp8] (mod=01, REX.W)。CF=0 なら mem64 を dst に移す。
pub fn cmovae_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let take = {
        let cf = read_cf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(cf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVAE r32, m32 [base+disp8] (mod=01)。CF=0 なら mem32 を dst に移す。
pub fn cmovae_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let take = {
        let cf = read_cf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(cf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVE r64, m64 (RBP+disp32)。ZF=1 なら mem64 を dst に移す。
pub fn cmove_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let take = read_zf(b);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVNE r64, m64 (RBP+disp32)。grep 0x442f5f 対応。ZF=0 なら mem64 を dst に移す。
pub fn cmovne_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVNE r64, m64 [base+disp8]。ZF=0 なら mem64 を dst に移す。ed 0x4b5cd8 対応。
pub fn cmovne_r64_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVNE r32, m32 [base+disp8]。ZF=0 なら mem32 を dst に移す。
pub fn cmovne_r32_mem8<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVNE r32, m32 (RBP+disp32)。ZF=0 なら mem32 を dst に移す。
pub fn cmovne_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVNE r64, m64 SIB+disp8 (no_index)。ZF=0 なら mem64 を dst に移す。
pub fn cmovne_r64_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVNE r32, m32 SIB+disp8 (no_index)。ZF=0 なら mem32 を dst に移す。
pub fn cmovne_r32_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVNE r32, m32 SIB+disp32 (no_index)。free 0x44801c 対応。
pub fn cmovne_r32_sibd32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    clear_hi(b, dst);
    Ok(())
}

/// CMOVNE r64, m64 SIB+disp32 (no_index)。ZF=0 なら mem64 を dst に移す。
pub fn cmovne_r64_sibd32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVE r64, m64 SIB+disp8 (no_index)。ZF=1 なら mem64 を dst に移す。
pub fn cmove_r64_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let take = read_zf(b);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVE r32, m32 SIB+disp8 (no_index)。ZF=1 なら mem32 を dst に移す。
pub fn cmove_r32_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let take = read_zf(b);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVE r32, m32 (RBP+disp32)。ZF=1 なら mem32 を dst に移す。
pub fn cmove_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let take = read_zf(b);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVAE r32, m32 [base+disp32] (mod=10)。CF=0 なら mem32 を dst に移す。
pub fn cmovae_r32_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let take = {
        let cf = read_cf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(cf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVAE r64, m64 [base+disp32] (mod=10, REX.W)。CF=0 なら mem64 を dst に移す。
pub fn cmovae_r64_mem32<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let take = {
        let cf = read_cf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(cf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVNS r64, r/m64。SF=0 なら src を dst に移す（REX.W）。
pub fn cmovns_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = {
        let sf = read_sf(b);
        let zero = b.konst::<W32>(0);
        let one = b.konst::<W32>(1);
        let n = b.select::<W32>(sf, one, zero);
        b.cmp::<W32>(Cmp::Eq, n, zero)
    };
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVE r64, r/m64。ZF=1 なら src を dst に移す（REX.W）。
pub fn cmove_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = read_zf(b);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVNE r64, r/m64。ZF=0 なら src を dst に移す（REX.W）。
pub fn cmovne_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVB r64, r/m64。CF=1 なら src を dst に移す（REX.W）。
pub fn cmovb_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = read_cf(b);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVO r32, r/m32。OF=1 なら src を dst に移す。
pub fn cmovo_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = read_of(b);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVO r64, r/m64 (REX.W)。
pub fn cmovo_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = read_of(b);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVNO r32。OF=0 なら移す。
pub fn cmovno_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVNO r64 (REX.W)。
pub fn cmovno_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVS r32。SF=1 なら移す。
pub fn cmovs_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = read_sf(b);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVS r32, m32 SIB mod=00 (no_index)。SF=1 なら mem32 を dst に移す。sed 0x4c9eb0 対応。
pub fn cmovs_r32_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, 0);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let take = read_sf(b);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVS r64, m64 SIB mod=00 (no_index, REX.W)。SF=1 なら mem64 を dst に移す。
pub fn cmovs_r64_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, 0);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let take = read_sf(b);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVS r64 (REX.W)。
pub fn cmovs_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = read_sf(b);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVP r32。PF=1 なら移す。
pub fn cmovp_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = read_pf(b);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVP r64 (REX.W)。
pub fn cmovp_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let take = read_pf(b);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVNP r32。PF=0 なら移す。
pub fn cmovnp_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let pf = read_pf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(pf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVNP r64 (REX.W)。
pub fn cmovnp_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let pf = read_pf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(pf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVL r32。SF!=OF なら移す。
pub fn cmovl_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Ne, sf_n, of_n);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVL r64 (REX.W)。
pub fn cmovl_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Ne, sf_n, of_n);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVGE r32。SF==OF なら移す。
pub fn cmovge_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, sf_n, of_n);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVGE r64 (REX.W)。
pub fn cmovge_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, sf_n, of_n);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVGE r32, m32 SIB+disp8 (no_index)。SF==OF なら mem32 を dst に移す。seq 0x4d137a 対応。
pub fn cmovge_r32_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, sf_n, of_n);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVL r32, m32 SIB mod=00 (no_index)。SF!=OF なら mem32 を dst に移す。cut 0x492257 対応。
pub fn cmovl_r32_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, 0);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Ne, sf_n, of_n);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVL r64, m64 SIB mod=00 (no_index, REX.W)。SF!=OF なら mem64 を dst に移す。
pub fn cmovl_r64_sib<B: Backend>(b: &mut B, dst: Gpr, base: Gpr) -> Flow<B> {
    let addr = eff_addr(b, base, 0);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Ne, sf_n, of_n);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVGE r64, m64 SIB+disp8 (no_index, REX.W)。SF==OF なら mem64 を dst に移す。
pub fn cmovge_r64_sibd<B: Backend>(b: &mut B, dst: Gpr, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, sf_n, of_n);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVLE r32。ZF=1 または SF!=OF なら移す。
pub fn cmovle_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let zf = read_zf(b);
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let ne = b.cmp::<W32>(Cmp::Ne, sf_n, of_n);
    let ne_n = b.select::<W32>(ne, one, zero);
    let zf_n = b.select::<W32>(zf, one, zero);
    let either = b.or::<W32>(zf_n, ne_n);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVLE r64 (REX.W)。
pub fn cmovle_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let zf = read_zf(b);
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let ne = b.cmp::<W32>(Cmp::Ne, sf_n, of_n);
    let ne_n = b.select::<W32>(ne, one, zero);
    let zf_n = b.select::<W32>(zf, one, zero);
    let either = b.or::<W32>(zf_n, ne_n);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVG r32。ZF=0 かつ SF==OF なら移す。
pub fn cmovg_r32<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let zf = read_zf(b);
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let eq = b.cmp::<W32>(Cmp::Eq, sf_n, of_n);
    let eq_n = b.select::<W32>(eq, one, zero);
    let zf_n = b.select::<W32>(zf, one, zero);
    let zf_zero = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let zf_zero_n = b.select::<W32>(zf_zero, one, zero);
    let both = b.and::<W32>(zf_zero_n, eq_n);
    let take = b.cmp::<W32>(Cmp::Ne, both, zero);
    let srcv = read(b, src);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVG r64 (REX.W)。
pub fn cmovg_r64<B: Backend>(b: &mut B, dst: Gpr, src: Gpr) -> Flow<B> {
    let zf = read_zf(b);
    let sf = read_sf(b);
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let sf_n = b.select::<W32>(sf, one, zero);
    let of_n = b.select::<W32>(of, one, zero);
    let eq = b.cmp::<W32>(Cmp::Eq, sf_n, of_n);
    let eq_n = b.select::<W32>(eq, one, zero);
    let zf_n = b.select::<W32>(zf, one, zero);
    let zf_zero = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let zf_zero_n = b.select::<W32>(zf_zero, one, zero);
    let both = b.and::<W32>(zf_zero_n, eq_n);
    let take = b.cmp::<W32>(Cmp::Ne, both, zero);
    let srcv = read64(b, src);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVE r64, m64 [RIP+disp32] (0F 44 /r RIP、REX.W)。ZF=1 なら移す。
pub fn cmove_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let take = read_zf(b);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVE r32, m32 [RIP+disp32]。ZF=1 なら移す。
pub fn cmove_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let take = read_zf(b);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVE r32, m32 [disp32] abs (32ビット)。
pub fn cmove_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let take = read_zf(b);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVNE r64, m64 [RIP+disp32] (0F 45 /r RIP、REX.W)。ZF=0 なら移す。
pub fn cmovne_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVNE r32, m32 [RIP+disp32]。ZF=0 なら移す。
pub fn cmovne_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVBE r32, m32 [RIP+disp32]。CF=1 または ZF=1 なら移す。sv 0x4512c9 対応。
pub fn cmovbe_r32_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVBE r64, m64 [RIP+disp32]。CF=1 または ZF=1 なら移す。
pub fn cmovbe_r64_rip<B: Backend>(b: &mut B, dst: Gpr, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let srcv: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let dstv = read64(b, dst);
    let v = b.select::<W64>(take, srcv, dstv);
    write64(b, dst, v);
    Ok(())
}

/// CMOVBE r32, m32 [disp32] abs (32ビット)。
pub fn cmovbe_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}

/// CMOVNE r32, m32 [disp32] abs (32ビット)。
pub fn cmovne_r32_abs<B: Backend>(b: &mut B, dst: Gpr, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let srcv: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_n, zero);
    let dstv = read(b, dst);
    let v = b.select::<W32>(take, srcv, dstv);
    write(b, dst, v);
    Ok(())
}
