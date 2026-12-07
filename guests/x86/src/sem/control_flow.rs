// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 分岐・呼び出し・復帰・ループ命令（Jcc・JMP・CALL・RET・LOOP）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W32, W64};

use super::flags::{cf_num, of_num, read_cf, read_of, read_pf, read_sf, read_zf, sf_num, zf_num};
use super::state::{
    DATA_READ, DATA_WRITE, Gpr, eff_addr, eff_addr32, eip_ref, esp_ref, read, read64,
    sib_addr_scaled, sib_addr_scaled_abs, write, write64,
};

/// JE rel8。ZF=1 なら eip+2+disp に飛ぶ。
pub fn je<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let zf = read_zf(b);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(zf, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JECXZ rel8 (E3)。ECX=0 なら eip+2+disp に飛ぶ。i386 vi 0x8109740 対応。
pub fn jcxz32<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let x = read(b, Gpr(1));
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Eq, x, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JRCXZ rel8 (E3、64ビット)。RCX=0 なら eip+2+disp に飛ぶ。
pub fn jcxz64<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let x = read64(b, Gpr(1));
    let zero = b.konst::<W64>(0);
    let take = b.cmp::<W64>(Cmp::Eq, x, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JB rel8。CF=1 なら eip+2+disp に飛ぶ。
pub fn jb<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let cf = read_cf(b);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(cf, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JAE rel8。CF=0 なら eip+2+disp に飛ぶ。
pub fn jae<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let cf = read_cf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let cf_is_set = b.select::<W32>(cf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, cf_is_set, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JBE rel8。CF=1 または ZF=1 なら eip+2+disp に飛ぶ。
pub fn jbe<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JA rel8。CF=0 かつ ZF=0 なら eip+2+disp に飛ぶ。
pub fn ja<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Eq, either, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JL rel8。SF!=OF なら eip+2+disp に飛ぶ（符号付き小なり）。
pub fn jl<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let sf = sf_num(b);
    let of = of_num(b);
    let take = b.cmp::<W32>(Cmp::Ne, sf, of);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JGE rel8。SF==OF なら eip+2+disp に飛ぶ（符号付き以上）。
pub fn jge<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let sf = sf_num(b);
    let of = of_num(b);
    let take = b.cmp::<W32>(Cmp::Eq, sf, of);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JLE rel8。ZF=1 または SF!=OF なら eip+2+disp に飛ぶ（符号付き以下）。
pub fn jle<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let zf = zf_num(b);
    let sf = sf_num(b);
    let of = of_num(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let ne = b.cmp::<W32>(Cmp::Ne, sf, of);
    let ne_n = b.select::<W32>(ne, one, zero);
    let either = b.or::<W32>(zf, ne_n);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JG rel8。ZF=0 かつ SF==OF なら eip+2+disp に飛ぶ（符号付き大なり）。
pub fn jg<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let zf = zf_num(b);
    let sf = sf_num(b);
    let of = of_num(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let eq = b.cmp::<W32>(Cmp::Eq, sf, of);
    let eq_n = b.select::<W32>(eq, one, zero);
    let zf_is_clear = b.cmp::<W32>(Cmp::Eq, zf, zero);
    let zf_ok = b.select::<W32>(zf_is_clear, one, zero);
    let both = b.and::<W32>(eq_n, zf_ok);
    let take = b.cmp::<W32>(Cmp::Ne, both, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JNE rel8。ZF=0 なら eip+2+disp に飛ぶ。
/// if_then は肯定分岐のみのため、ZF の否定は select で作る。
pub fn jne<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let zf = read_zf(b);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let zf_num = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, zf_num, zero);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// CALL rel32。戻り（eip+5）を積み、eip+5+disp に飛ぶ。
pub fn call_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let ret_addr = eip.wrapping_add(5);
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let addr = b.zext::<W32, W64>(next);
    let ret = b.konst::<W32>(ret_addr);
    b.store::<W32>(addr, ret, DATA_WRITE)?;
    let target = ret_addr.wrapping_add(disp as u32);
    let t = b.konst::<W32>(target);
    b.set(eip_ref(), t);
    let tj = b.konst::<W64>(target as u64);
    b.jump(tj);
    Ok(())
}

/// RET。スタック先頭を eip に戻す。
pub fn ret<B: Backend>(b: &mut B) -> Flow<B> {
    let esp = read(b, Gpr(4));
    let addr = b.zext::<W32, W64>(esp);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    b.set(eip_ref(), v);
    let w = b.zext::<W32, W64>(v);
    b.jump(w);
    let four = b.konst::<W32>(4);
    let next = b.add::<W32>(esp, four);
    b.set(esp_ref(), next);
    Ok(())
}

/// RET imm16 (C2 iw、32ビット)。戻り番地を POP してから ESP を imm16 分だけ上げる。
pub fn ret_imm<B: Backend>(b: &mut B, imm: u16) -> Flow<B> {
    let esp = read(b, Gpr(4));
    let addr = b.zext::<W32, W64>(esp);
    let v: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    b.set(eip_ref(), v);
    let w = b.zext::<W32, W64>(v);
    b.jump(w);
    let n = b.konst::<W32>(4u32.wrapping_add(u32::from(imm)));
    let next = b.add::<W32>(esp, n);
    b.set(esp_ref(), next);
    Ok(())
}

/// CALL rel32 (64ビット)。戻り（次 RIP）を積み、次 RIP+disp に飛ぶ。
/// next_rip は接頭辞込みの次命令先頭である。RIP は 4GB 未満を想定し、
/// 下位で eip を更新する。
pub fn call_rel64<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    let ret_addr = next_rip;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(ret_addr);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let target = ret_addr.wrapping_add(disp as i64 as u64);
    let t = b.konst::<W32>(target as u32);
    b.set(eip_ref(), t);
    let tj = b.konst::<W64>(target);
    b.jump(tj);
    Ok(())
}

/// RET (64ビット)。スタック先頭を RIP に戻す。
pub fn ret64<B: Backend>(b: &mut B) -> Flow<B> {
    let rsp = read64(b, Gpr(4));
    let v: B::V<W64> = b.load::<W64>(rsp, DATA_READ)?;
    let lo: B::V<W32> = b.trunc::<W64, W32>(v);
    b.set(eip_ref(), lo);
    b.jump(v);
    let eight = b.konst::<W64>(8);
    let next = b.add::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    Ok(())
}

/// RET imm16 (C2 iw、64ビット)。戻り番地を POP してから RSP を imm16 分だけ上げる。
pub fn ret64_imm<B: Backend>(b: &mut B, imm: u16) -> Flow<B> {
    let rsp = read64(b, Gpr(4));
    let v: B::V<W64> = b.load::<W64>(rsp, DATA_READ)?;
    let lo: B::V<W32> = b.trunc::<W64, W32>(v);
    b.set(eip_ref(), lo);
    b.jump(v);
    let n = b.konst::<W64>(8u64 + u64::from(imm));
    let next = b.add::<W64>(rsp, n);
    write64(b, Gpr(4), next);
    Ok(())
}

/// LOOP rel8。ECX を 1 減じ、0 でなければ eip+2+disp に飛ぶ。
/// busybox の繰り返しに使う最小形である。EFLAGS には影響しない（SDM 通り）。
pub fn loop_rel8<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let ecx = read(b, Gpr(1));
    let one = b.konst::<W32>(1);
    let next = b.sub::<W32>(ecx, one);
    write(b, Gpr(1), next);
    let zero = b.konst::<W32>(0);
    let again = b.cmp::<W32>(Cmp::Ne, next, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(again, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JMP rel32。eip+5+disp32 に飛ぶ。
pub fn jmp_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let target = eip.wrapping_add(5).wrapping_add(disp as u32);
    let t = b.konst::<W32>(target);
    b.set(eip_ref(), t);
    let tj = b.konst::<W64>(target as u64);
    b.jump(tj);
    Ok(())
}

/// JMP rel8。eip からの相対（呼び出し側が eip+2 基準の完成形を渡す）。
pub fn jmp8<B: Backend>(b: &mut B, target: u32) -> Flow<B> {
    let t = b.konst::<W32>(target);
    b.set(eip_ref(), t);
    let tj = b.konst::<W64>(target as u64);
    b.jump(tj);
    Ok(())
}

/// CALL r/m64 [base+disp8] (FF /2 mod=01)。リターン先を積んで間接ジャンプ。
pub fn call_r64_mem8<B: Backend>(b: &mut B, eip_next: u64, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    // 64ビット CALL と同じく 8バイトで積む（RET64 と対になる）。
    let ret_addr = eip_next;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(ret_addr);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// CALL r/m32 [base+disp8] (FF /2 mod=01、32ビット)。
pub fn call_r32_mem8<B: Backend>(b: &mut B, eip_next: u32, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let saddr = b.zext::<W32, W64>(next);
    let ret = b.konst::<W32>(ret_addr);
    b.store::<W32>(saddr, ret, DATA_WRITE)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

fn jcc_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32, take: B::B) -> Flow<B> {
    let target = eip.wrapping_add(6).wrapping_add(disp as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JO rel32。OF=1 なら飛ぶ。
pub fn jo_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let take = read_of(b);
    jcc_rel32(b, eip, disp, take)
}

/// JNO rel32。OF=0 なら飛ぶ。
pub fn jno_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    jcc_rel32(b, eip, disp, take)
}

/// JB rel32。CF=1 なら飛ぶ。
pub fn jb_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let take = read_cf(b);
    jcc_rel32(b, eip, disp, take)
}

/// JAE rel32。CF=0 なら飛ぶ。
pub fn jae_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let cf = read_cf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(cf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    jcc_rel32(b, eip, disp, take)
}

/// JE rel32。ZF=1 なら飛ぶ。
pub fn je_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let take = read_zf(b);
    jcc_rel32(b, eip, disp, take)
}

/// JNE rel32。ZF=0 なら飛ぶ。
pub fn jne_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let zf = read_zf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(zf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    jcc_rel32(b, eip, disp, take)
}

/// JBE rel32。CF=1 または ZF=1 なら飛ぶ。
pub fn jbe_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    jcc_rel32(b, eip, disp, take)
}

/// JA rel32。CF=0 かつ ZF=0 なら飛ぶ。
pub fn ja_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let cf = cf_num(b);
    let zf = zf_num(b);
    let either = b.or::<W32>(cf, zf);
    let zero = b.konst::<W32>(0);
    let take = b.cmp::<W32>(Cmp::Eq, either, zero);
    jcc_rel32(b, eip, disp, take)
}

/// JS rel32。SF=1 なら飛ぶ。
pub fn js_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let take = read_sf(b);
    jcc_rel32(b, eip, disp, take)
}

/// JNS rel32。SF=0 なら飛ぶ。
pub fn jns_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let sf = read_sf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(sf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    jcc_rel32(b, eip, disp, take)
}

/// JP rel32。PF=1 なら飛ぶ。
pub fn jp_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let take = read_pf(b);
    jcc_rel32(b, eip, disp, take)
}

/// JNP rel32。PF=0 なら飛ぶ。
pub fn jnp_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let pf = read_pf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(pf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    jcc_rel32(b, eip, disp, take)
}

/// JL rel32。SF!=OF なら飛ぶ。
pub fn jl_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let sf = sf_num(b);
    let of = of_num(b);
    let take = b.cmp::<W32>(Cmp::Ne, sf, of);
    jcc_rel32(b, eip, disp, take)
}

/// JGE rel32。SF==OF なら飛ぶ。
pub fn jge_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let sf = sf_num(b);
    let of = of_num(b);
    let take = b.cmp::<W32>(Cmp::Eq, sf, of);
    jcc_rel32(b, eip, disp, take)
}

/// JLE rel32。ZF=1 または SF!=OF なら飛ぶ。
pub fn jle_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let zf = zf_num(b);
    let sf = sf_num(b);
    let of = of_num(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let ne = b.cmp::<W32>(Cmp::Ne, sf, of);
    let ne_n = b.select::<W32>(ne, one, zero);
    let either = b.or::<W32>(zf, ne_n);
    let take = b.cmp::<W32>(Cmp::Ne, either, zero);
    jcc_rel32(b, eip, disp, take)
}

/// JG rel32。ZF=0 かつ SF==OF なら飛ぶ。
pub fn jg_rel32<B: Backend>(b: &mut B, eip: u32, disp: i32) -> Flow<B> {
    let zf = zf_num(b);
    let sf = sf_num(b);
    let of = of_num(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let eq = b.cmp::<W32>(Cmp::Eq, sf, of);
    let eq_n = b.select::<W32>(eq, one, zero);
    let zf_clear = b.cmp::<W32>(Cmp::Eq, zf, zero);
    let zf_ok = b.select::<W32>(zf_clear, one, zero);
    let both = b.and::<W32>(eq_n, zf_ok);
    let take = b.cmp::<W32>(Cmp::Ne, both, zero);
    jcc_rel32(b, eip, disp, take)
}

/// JMP r/m64 reg-direct (FF /4 mod=11)。64ビット間接ジャンプ。
pub fn jmp_r64_rm<B: Backend>(b: &mut B, src: Gpr) -> Flow<B> {
    let target64: B::V<W64> = read64(b, src);
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// JMP r/m32 reg-direct (FF /4 mod=11、32ビット)。
pub fn jmp_r32_rm<B: Backend>(b: &mut B, src: Gpr) -> Flow<B> {
    let target: B::V<W32> = read(b, src);
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// JMP [base] (FF /4 mod=00)。64ビット。
pub fn jmp_r64_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// JMP [base] (FF /4 mod=00、32ビット)。
pub fn jmp_r32_memnd<B: Backend>(b: &mut B, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// JMP [base+index*scale] (FF /4 SIB mod=00)。64ビット間接ジャンプ。
pub fn jmp_r64_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// JMP [index*scale+disp32] (FF /4 SIB mod=00 base=直接番地)。64ビット。
pub fn jmp_r64_sibabs<B: Backend>(b: &mut B, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// JMP [disp32] (FF /4 SIB mod=00 base=直接番地、index なし)。64ビット。
pub fn jmp_r64_abs<B: Backend>(b: &mut B, disp: i32) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// JMP [index*scale+disp32] (FF /4 SIB mod=00 base=直接番地)。32ビット。
pub fn jmp_r32_sibabs<B: Backend>(b: &mut B, idx: Gpr, shift: u32, disp: i32) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// JMP [base+index*scale] (FF /4 SIB mod=00、32ビット)。
pub fn jmp_r32_sib<B: Backend>(b: &mut B, base: Gpr, idx: Gpr, shift: u32) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// JMP [base+disp8] (FF /4 mod=01)。64ビット。
pub fn jmp_r64_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// JMP [base+disp8] (FF /4 mod=01、32ビット)。
pub fn jmp_r32_mem8<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> Flow<B> {
    let addr = eff_addr(b, base, disp);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// JMP [base+disp32] (FF /4 mod=10)。64ビット。
pub fn jmp_r64_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// JMP [base+disp32] (FF /4 mod=10、32ビット)。
pub fn jmp_r32_mem32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// JMP [RIP+disp32] (FF /4 RIP)。64ビット。
pub fn jmp_r64_rip<B: Backend>(b: &mut B, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// JMP [disp32] abs (32ビット)。
pub fn jmp_r32_abs<B: Backend>(b: &mut B, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// CALL [RIP+disp32] (FF /2 RIP)。64ビット間接コール。
pub fn call_r64_rip<B: Backend>(b: &mut B, eip_next: u64, next_rip: u64, disp: i32) -> Flow<B> {
    let base = b.konst::<W64>(next_rip);
    let d = b.konst::<W64>(disp as i64 as u64);
    let addr = b.add::<W64>(base, d);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(ret_addr);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// CALL [disp32] abs (32ビット)。
pub fn call_r32_abs<B: Backend>(b: &mut B, eip_next: u32, addr32: u32) -> Flow<B> {
    let addr = b.konst::<W64>(addr32 as u64);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let saddr = b.zext::<W32, W64>(next);
    let ret = b.konst::<W32>(ret_addr);
    b.store::<W32>(saddr, ret, DATA_WRITE)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// JO rel8。OF=1 なら分岐。
pub fn jo<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let of = read_of(b);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(of, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JNO rel8。OF=0 なら分岐。
pub fn jno<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let of = read_of(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(of, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JS rel8。SF=1 なら分岐。
pub fn js<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let sf = read_sf(b);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(sf, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JNS rel8。SF=0 なら分岐。
pub fn jns<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let sf = read_sf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(sf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JP rel8。PF=1 なら分岐。
pub fn jp<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let pf = read_pf(b);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(pf, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// JNP rel8。PF=0 なら分岐。
pub fn jnp<B: Backend>(b: &mut B, eip: u32, disp: i8) -> Flow<B> {
    let pf = read_pf(b);
    let zero = b.konst::<W32>(0);
    let one = b.konst::<W32>(1);
    let n = b.select::<W32>(pf, one, zero);
    let take = b.cmp::<W32>(Cmp::Eq, n, zero);
    let target = eip.wrapping_add(2).wrapping_add(disp as i32 as u32);
    let t = b.konst::<W32>(target);
    let tj = b.konst::<W64>(target as u64);
    b.if_then(take, |b| {
        b.set(eip_ref(), t);
        b.jump(tj);
        Ok(())
    })?;
    Ok(())
}

/// CALL [base] (FF /2 SIB mod=00 no_index)。64ビット間接コール。
pub fn call_r64_memnd<B: Backend>(b: &mut B, eip_next: u64, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(ret_addr);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// CALL [base+index*scale] (FF /2 SIB mod=00)。64ビット間接コール。
pub fn call_r64_sib<B: Backend>(
    b: &mut B,
    eip_next: u64,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(ret_addr);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// CALL [disp32] (FF /2 SIB mod=00 base=直接番地、index なし)。64ビット間接コール。
pub fn call_r64_abs<B: Backend>(b: &mut B, eip_next: u64, disp: i32) -> Flow<B> {
    let addr = b.konst::<W64>(disp as i64 as u64);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(eip_next);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// CALL [index*scale+disp32] (FF /2 SIB mod=00 base=直接番地)。64ビット間接コール。
pub fn call_r64_sibabs<B: Backend>(
    b: &mut B,
    eip_next: u64,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(eip_next);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// CALL [index*scale+disp32] (FF /2 SIB mod=00 base=直接番地)。32ビット間接コール。
pub fn call_r32_sibabs<B: Backend>(
    b: &mut B,
    eip_next: u32,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled_abs(b, shift, disp, idx);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let saddr = b.zext::<W32, W64>(next);
    let ret = b.konst::<W32>(eip_next);
    b.store::<W32>(saddr, ret, DATA_WRITE)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// CALL [base+index*scale+disp8] (FF /2 SIB mod=01)。64ビット間接コール。
pub fn call_r64_sibd<B: Backend>(
    b: &mut B,
    eip_next: u64,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(ret_addr);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// CALL [base+index*scale+disp32] (FF /2 SIB mod=10)。64ビット間接コール。
pub fn call_r64_sibd32<B: Backend>(
    b: &mut B,
    eip_next: u64,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(ret_addr);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// CALL [base] (FF /2 SIB mod=00 no_index、32ビット)。
pub fn call_r32_memnd<B: Backend>(b: &mut B, eip_next: u32, base: Gpr) -> Flow<B> {
    let addr = read64(b, base);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let saddr = b.zext::<W32, W64>(next);
    let ret = b.konst::<W32>(ret_addr);
    b.store::<W32>(saddr, ret, DATA_WRITE)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// CALL [base+index*scale] (FF /2 SIB mod=00、32ビット)。
pub fn call_r32_sib<B: Backend>(
    b: &mut B,
    eip_next: u32,
    base: Gpr,
    idx: Gpr,
    shift: u32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, 0, base, idx);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let saddr = b.zext::<W32, W64>(next);
    let ret = b.konst::<W32>(ret_addr);
    b.store::<W32>(saddr, ret, DATA_WRITE)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// CALL [base+index*scale+disp8] (FF /2 SIB mod=01)。32ビット間接コール。
pub fn call_r32_sibd<B: Backend>(
    b: &mut B,
    eip_next: u32,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i8,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp as i32, base, idx);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let saddr = b.zext::<W32, W64>(next);
    let ret = b.konst::<W32>(ret_addr);
    b.store::<W32>(saddr, ret, DATA_WRITE)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// CALL [base+index*scale+disp32] (FF /2 SIB mod=10)。32ビット間接コール。
pub fn call_r32_sibd32<B: Backend>(
    b: &mut B,
    eip_next: u32,
    base: Gpr,
    idx: Gpr,
    shift: u32,
    disp: i32,
) -> Flow<B> {
    let addr = sib_addr_scaled(b, shift, disp, base, idx);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let saddr = b.zext::<W32, W64>(next);
    let ret = b.konst::<W32>(ret_addr);
    b.store::<W32>(saddr, ret, DATA_WRITE)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// CALL r/m64 [base+disp32] (FF /2 mod=10)。リターン先を積んで間接ジャンプ。
pub fn call_r64_mem32<B: Backend>(b: &mut B, eip_next: u64, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let target64: B::V<W64> = b.load::<W64>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(ret_addr);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// CALL r/m32 [base+disp32] (FF /2 mod=10、32ビット)。
pub fn call_r32_mem32<B: Backend>(b: &mut B, eip_next: u32, base: Gpr, disp: i32) -> Flow<B> {
    let addr = eff_addr32(b, base, disp);
    let target: B::V<W32> = b.load::<W32>(addr, DATA_READ)?;
    let ret_addr = eip_next;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let saddr = b.zext::<W32, W64>(next);
    let ret = b.konst::<W32>(ret_addr);
    b.store::<W32>(saddr, ret, DATA_WRITE)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}

/// CALL r/m64 reg-direct (FF /2 mod=11)。64ビット間接コール。
pub fn call_r64_rm<B: Backend>(b: &mut B, eip_next: u64, src: Gpr) -> Flow<B> {
    let target64: B::V<W64> = read64(b, src);
    let ret_addr = eip_next;
    let rsp = read64(b, Gpr(4));
    let eight = b.konst::<W64>(8);
    let next = b.sub::<W64>(rsp, eight);
    write64(b, Gpr(4), next);
    let ret = b.konst::<W64>(ret_addr);
    b.store::<W64>(next, ret, DATA_WRITE)?;
    let t32: B::V<W32> = b.trunc::<W64, W32>(target64);
    b.set(eip_ref(), t32);
    b.jump(target64);
    Ok(())
}

/// CALL r/m32 reg-direct (FF /2 mod=11、32ビット)。
pub fn call_r32_rm<B: Backend>(b: &mut B, eip_next: u32, src: Gpr) -> Flow<B> {
    let target: B::V<W32> = read(b, src);
    let ret_addr = eip_next;
    let esp = read(b, Gpr(4));
    let four = b.konst::<W32>(4);
    let next = b.sub::<W32>(esp, four);
    b.set(esp_ref(), next);
    let saddr = b.zext::<W32, W64>(next);
    let ret = b.konst::<W32>(ret_addr);
    b.store::<W32>(saddr, ret, DATA_WRITE)?;
    b.set(eip_ref(), target);
    let tj = b.zext::<W32, W64>(target);
    b.jump(tj);
    Ok(())
}
