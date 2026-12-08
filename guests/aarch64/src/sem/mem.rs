// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A64 のロード・ストア命令（即値・レジスタオフセット・リテラル・ペア・排他）である。

use polyisa_mem::Endian;
use polyisa_sem::{Backend, Flow, W8, W16, W32, W64};

use super::state::{Gpr, data_read, data_write, k32, k64, lr_acc, read, sc_acc, write, write_w};

pub(super) fn addr_of<B: Backend>(b: &mut B, rn: Gpr, off: i64) -> B::V<W64> {
    let base = read(b, rn, true);
    let o = k64(b, off as u64);
    b.add(base, o)
}

fn do_load<B: Backend>(
    b: &mut B,
    rt: Gpr,
    addr: B::V<W64>,
    size: u32,
    sign: bool,
    to64: bool,
    endian: Endian,
) -> Flow<B> {
    let acc = data_read(endian);
    match (size, sign, to64) {
        (1, false, false) => {
            let v: B::V<W8> = b.load(addr, acc)?;
            let e = b.zext::<W8, W32>(v);
            write_w(b, rt, e, false);
        }
        (1, false, true) => {
            let v: B::V<W8> = b.load(addr, acc)?;
            let e = b.zext::<W8, W64>(v);
            write(b, rt, e, false);
        }
        (1, true, false) => {
            let v: B::V<W8> = b.load(addr, acc)?;
            let e = b.sext::<W8, W64>(v);
            let t = b.trunc::<W64, W32>(e);
            write_w(b, rt, t, false);
        }
        (1, true, true) => {
            let v: B::V<W8> = b.load(addr, acc)?;
            let e = b.sext::<W8, W64>(v);
            write(b, rt, e, false);
        }
        (2, false, false) => {
            let v: B::V<W16> = b.load(addr, acc)?;
            let e = b.zext::<W16, W32>(v);
            write_w(b, rt, e, false);
        }
        (2, false, true) => {
            let v: B::V<W16> = b.load(addr, acc)?;
            let e = b.zext::<W16, W64>(v);
            write(b, rt, e, false);
        }
        (2, true, false) => {
            let v: B::V<W16> = b.load(addr, acc)?;
            let e = b.sext::<W16, W64>(v);
            let t = b.trunc::<W64, W32>(e);
            write_w(b, rt, t, false);
        }
        (2, true, true) => {
            let v: B::V<W16> = b.load(addr, acc)?;
            let e = b.sext::<W16, W64>(v);
            write(b, rt, e, false);
        }
        (4, false, _) => {
            let v: B::V<W32> = b.load(addr, acc)?;
            write_w(b, rt, v, false);
        }
        (4, true, true) => {
            let v: B::V<W32> = b.load(addr, acc)?;
            let e = b.sext::<W32, W64>(v);
            write(b, rt, e, false);
        }
        (8, _, _) => {
            let v: B::V<W64> = b.load(addr, acc)?;
            write(b, rt, v, false);
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn do_store<B: Backend>(b: &mut B, rt: Gpr, addr: B::V<W64>, size: u32, endian: Endian) -> Flow<B> {
    let acc = data_write(endian);
    let v = read(b, rt, false);
    b.probe(addr, size, acc)?;
    match size {
        1 => {
            let t = b.trunc::<W64, W8>(v);
            b.store(addr, t, acc)?
        }
        2 => {
            let t = b.trunc::<W64, W16>(v);
            b.store(addr, t, acc)?
        }
        4 => {
            let t = b.trunc::<W64, W32>(v);
            b.store(addr, t, acc)?
        }
        _ => b.store(addr, v, acc)?,
    }
    Ok(())
}

/// unsigned 即値ロード/ストア。`imm` は size でスケール済み。
#[allow(clippy::too_many_arguments)]
pub fn ls_unsigned<B: Backend>(
    b: &mut B,
    rt: Gpr,
    rn: Gpr,
    imm: i64,
    size: u32,
    store: bool,
    sign: bool,
    to64: bool,
    endian: Endian,
) -> Flow<B> {
    let addr = addr_of(b, rn, imm);
    if store {
        do_store(b, rt, addr, size, endian)
    } else {
        do_load(b, rt, addr, size, sign, to64, endian)
    }
}

/// imm9 ロード/ストア。mode: 0=unscaled, 1=post, 3=pre。
#[allow(clippy::too_many_arguments)]
pub fn ls_imm9<B: Backend>(
    b: &mut B,
    rt: Gpr,
    rn: Gpr,
    imm: i64,
    size: u32,
    store: bool,
    sign: bool,
    to64: bool,
    mode: u32,
    endian: Endian,
) -> Flow<B> {
    let base = read(b, rn, true);
    match mode {
        1 => {
            let res = if store {
                do_store(b, rt, base, size, endian)
            } else {
                do_load(b, rt, base, size, sign, to64, endian)
            };
            let cur = read(b, rn, true);
            let o = k64(b, imm as u64);
            let nb = b.add(cur, o);
            write(b, rn, nb, true);
            res
        }
        3 => {
            let o = k64(b, imm as u64);
            let addr = b.add(base, o);
            write(b, rn, addr, true);
            if store {
                do_store(b, rt, addr, size, endian)
            } else {
                do_load(b, rt, addr, size, sign, to64, endian)
            }
        }
        _ => {
            let o = k64(b, imm as u64);
            let addr = b.add(base, o);
            if store {
                do_store(b, rt, addr, size, endian)
            } else {
                do_load(b, rt, addr, size, sign, to64, endian)
            }
        }
    }
}

/// レジスタオフセット。`amount` は S*log2(size) のシフト量。
#[allow(clippy::too_many_arguments)]
pub fn ls_regoff<B: Backend>(
    b: &mut B,
    rt: Gpr,
    rn: Gpr,
    rm: Gpr,
    option: u32,
    amount: u32,
    size: u32,
    store: bool,
    sign: bool,
    to64: bool,
    endian: Endian,
) -> Flow<B> {
    let v = read(b, rm, false);
    let e = match option {
        0 => {
            let t = b.trunc::<W64, W8>(v);
            b.zext::<W8, W64>(t)
        }
        1 => {
            let t = b.trunc::<W64, W16>(v);
            b.zext::<W16, W64>(t)
        }
        2 => {
            let t = b.trunc::<W64, W32>(v);
            b.zext::<W32, W64>(t)
        }
        3 => v,
        4 => {
            let t = b.trunc::<W64, W8>(v);
            b.sext::<W8, W64>(t)
        }
        5 => {
            let t = b.trunc::<W64, W16>(v);
            b.sext::<W16, W64>(t)
        }
        6 => {
            let t = b.trunc::<W64, W32>(v);
            b.sext::<W32, W64>(t)
        }
        _ => v,
    };
    let off = if amount == 0 {
        e
    } else {
        let s = k64(b, u64::from(amount));
        b.shl(e, s)
    };
    let base = read(b, rn, true);
    let addr = b.add(base, off);
    if store {
        do_store(b, rt, addr, size, endian)
    } else {
        do_load(b, rt, addr, size, sign, to64, endian)
    }
}

/// リテラルロード。`target` は pc + sext(imm19<<2)。
pub fn ls_lit<B: Backend>(
    b: &mut B,
    rt: Gpr,
    target: u64,
    size: u32,
    sign: bool,
    to64: bool,
    endian: Endian,
) -> Flow<B> {
    let addr = k64(b, target);
    do_load(b, rt, addr, size, sign, to64, endian)
}

/// PRFM。実行器では何もしない。
pub fn prfm<B: Backend>(_b: &mut B) -> Flow<B> {
    Ok(())
}

/// ペアロード/ストア。idx: 1=post,2=off,3=pre。
#[allow(clippy::too_many_arguments)]
pub fn ls_pair<B: Backend>(
    b: &mut B,
    rt: Gpr,
    rt2: Gpr,
    rn: Gpr,
    imm: i64,
    size: u32,
    store: bool,
    idx: u32,
    endian: Endian,
) -> Flow<B> {
    let base = read(b, rn, true);
    let io = k64(b, imm as u64);
    let addr = if idx == 1 { base } else { b.add(base, io) };
    if store {
        b.probe(addr, size * 2, data_write(endian))?;
        do_store(b, rt, addr, size, endian)?;
        let sz = k64(b, u64::from(size));
        let a2 = b.add(addr, sz);
        do_store(b, rt2, a2, size, endian)?;
    } else {
        do_load(b, rt, addr, size, false, size == 8, endian)?;
        let sz = k64(b, u64::from(size));
        let a2 = b.add(addr, sz);
        do_load(b, rt2, a2, size, false, size == 8, endian)?;
    }
    // 書き戻し: ポスト(1) は base+imm、プレ(3) は addr=base+imm そのもの。
    if idx == 1 {
        let wb = b.add(base, io);
        write(b, rn, wb, true);
    } else if idx == 3 {
        write(b, rn, addr, true);
    }
    Ok(())
}

/// 排他ロード。
pub fn ldxr<B: Backend>(b: &mut B, rt: Gpr, rn: Gpr, size: u32, endian: Endian) -> Flow<B> {
    let addr = read(b, rn, true);
    let acc = lr_acc(endian);
    match size {
        1 => {
            let v: B::V<W8> = b.load_reserved(addr, acc)?;
            let e = b.zext::<W8, W32>(v);
            write_w(b, rt, e, false);
        }
        2 => {
            let v: B::V<W16> = b.load_reserved(addr, acc)?;
            let e = b.zext::<W16, W32>(v);
            write_w(b, rt, e, false);
        }
        4 => {
            let v: B::V<W32> = b.load_reserved(addr, acc)?;
            write_w(b, rt, v, false);
        }
        _ => {
            let v: B::V<W64> = b.load_reserved(addr, acc)?;
            write(b, rt, v, false);
        }
    }
    Ok(())
}

/// 排他ストア。成功すると rs に 0 を書く。
pub fn stxr<B: Backend>(
    b: &mut B,
    rs: Gpr,
    rt: Gpr,
    rn: Gpr,
    size: u32,
    endian: Endian,
) -> Flow<B> {
    let addr = read(b, rn, true);
    let acc = sc_acc(endian);
    let v = read(b, rt, false);
    let ok = match size {
        1 => {
            let t = b.trunc::<W64, W8>(v);
            b.store_conditional(addr, t, acc)?
        }
        2 => {
            let t = b.trunc::<W64, W16>(v);
            b.store_conditional(addr, t, acc)?
        }
        4 => {
            let t = b.trunc::<W64, W32>(v);
            b.store_conditional(addr, t, acc)?
        }
        _ => b.store_conditional(addr, v, acc)?,
    };
    let z0 = k32(b, 0);
    let o1 = k32(b, 1);
    let code = b.select::<W32>(ok, z0, o1);
    write_w(b, rs, code, false);
    Ok(())
}
