// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! A32 のロード/ストア・ブロック転送・排他アクセス・分岐・ヒント命令である。

use polyisa_sem::{Backend, Flow, W32, W64};

use super::dp::sh_imm;
use super::state::{
    DATA_READ, DATA_WRITE, Gpr, LR_ACC, SC_ACC, a64, flag_c, k32, k64, rd, unimpl, wr,
};

// ---- 単一ロード/ストア ----

/// `ls_imm`/`ls_reg` 共通。`reg_off` が真ならオフセットはシフト済みレジスタ。
pub fn ls<B: Backend>(b: &mut B, word: u32, pc: u64, reg_off: bool) -> Flow<B> {
    let p = (word >> 24) & 1 != 0;
    let u = (word >> 23) & 1 != 0;
    let byte = (word >> 22) & 1 != 0;
    let w = (word >> 21) & 1 != 0;
    let l = (word >> 20) & 1 != 0;
    let rn = ((word >> 16) & 0xf) as u8;
    let rt = ((word >> 12) & 0xf) as u8;
    let base = rd(b, rn, pc);
    let off = if reg_off {
        let rm = (word & 0xf) as u8;
        let ty = (word >> 5) & 3;
        let amt = (word >> 7) & 31;
        let v = rd(b, rm, pc);
        let c = flag_c(b);
        let (o, _) = sh_imm(b, v, ty, amt, c);
        o
    } else {
        k32(b, word & 0xfff)
    };
    let delta = if u {
        off
    } else {
        let n = b.not(off);
        let __h52 = k32(b, 1);

        b.add(n, __h52)
    };
    let addr = if p { b.add(base, delta) } else { base };
    if l {
        if byte {
            let __h53 = a64(b, addr);

            let v = b.load::<polyisa_sem::W8>(__h53, DATA_READ)?;
            let v = b.zext::<polyisa_sem::W8, W32>(v);
            wr(b, rt, v);
        } else {
            let __h54 = a64(b, addr);

            let v = b.load::<W32>(__h54, DATA_READ)?;
            wr(b, rt, v);
        }
    } else {
        let v = rd(b, rt, pc);
        if byte {
            let v8 = b.trunc::<W32, polyisa_sem::W8>(v);
            let __h55 = a64(b, addr);

            b.store::<polyisa_sem::W8>(__h55, v8, DATA_WRITE)?;
        } else {
            let __h56 = a64(b, addr);

            b.store::<W32>(__h56, v, DATA_WRITE)?;
        }
    }
    // 書き戻し。T 形式（P=0,W=1）はユーザでは書き戻しだけなら同じ。
    let wb = p && w || !p;
    if wb {
        let nb = b.add(base, delta);
        b.set(Gpr(rn).state(), nb);
    }
    Ok(())
}

// ---- 追加ロード/ストア（半・符号・ダブル）----

/// `els_h`/`els_d` 共通。sh = bits[6:5]（1: 半, 2: ダブル, 3: 符号）。
pub fn els<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let p = (word >> 24) & 1 != 0;
    let u = (word >> 23) & 1 != 0;
    let i = (word >> 22) & 1 != 0;
    let w = (word >> 21) & 1 != 0;
    let l = (word >> 20) & 1 != 0;
    let rn = ((word >> 16) & 0xf) as u8;
    let rt = ((word >> 12) & 0xf) as u8;
    let sh = (word >> 5) & 3;
    let base = rd(b, rn, pc);
    let off = if i {
        let hi = (word >> 8) & 0xf;
        let lo = word & 0xf;
        k32(b, hi << 4 | lo)
    } else {
        let rm = (word & 0xf) as u8;
        rd(b, rm, pc)
    };
    let delta = if u {
        off
    } else {
        let n = b.not(off);
        let __h57 = k32(b, 1);

        b.add(n, __h57)
    };
    let addr = if p { b.add(base, delta) } else { base };
    match (sh, l) {
        // strh
        (1, false) => {
            let v = rd(b, rt, pc);
            let v = b.trunc::<W32, polyisa_sem::W16>(v);
            let __h58 = a64(b, addr);

            b.store::<polyisa_sem::W16>(__h58, v, DATA_WRITE)?;
        }
        // ldrh
        (1, true) => {
            let __h59 = a64(b, addr);

            let v = b.load::<polyisa_sem::W16>(__h59, DATA_READ)?;
            let v = b.zext::<polyisa_sem::W16, W32>(v);
            wr(b, rt, v);
        }
        // ldrd：rt,rt+1 を 8 バイトで。(sh=10, L=0)
        (2, false) => {
            let __h63 = a64(b, addr);

            let v = b.load::<W64>(__h63, DATA_READ)?;
            let lo = b.trunc::<W64, W32>(v);
            let __h64 = k64(b, 32);
            let __h65 = b.shr_l(v, __h64);

            let hi = b.trunc::<W64, W32>(__h65);
            wr(b, rt, lo);
            wr(b, rt + 1, hi);
        }
        // ldrsb (sh=10, L=1)
        (2, true) => {
            let __h66 = a64(b, addr);

            let v = b.load::<polyisa_sem::W8>(__h66, DATA_READ)?;
            let v = b.sext::<polyisa_sem::W8, W32>(v);
            wr(b, rt, v);
        }
        // strd：rt,rt+1 を 8 バイトで。(sh=11, L=0)
        (3, false) => {
            let lo = rd(b, rt, pc);
            let hi = rd(b, rt + 1, pc);
            let lo64 = b.zext::<W32, W64>(lo);
            let hi64 = b.zext::<W32, W64>(hi);
            let __h60 = k64(b, 32);
            let __h61 = b.shl(hi64, __h60);

            let v = b.or(lo64, __h61);
            let __h62 = a64(b, addr);

            b.store::<W64>(__h62, v, DATA_WRITE)?;
        }
        // ldrsh (sh=11, L=1)
        _ => {
            let __h67 = a64(b, addr);

            let v = b.load::<polyisa_sem::W16>(__h67, DATA_READ)?;
            let v = b.sext::<polyisa_sem::W16, W32>(v);
            wr(b, rt, v);
        }
    }
    let wb = p && w || !p;
    if wb {
        let nb = b.add(base, delta);
        b.set(Gpr(rn).state(), nb);
    }
    Ok(())
}

// ---- ブロック転送 ----

/// LDM/STM。P(24) U(23) S(22) W(21) L(20)、rn=[19:16]、リスト=[15:0]。
/// ユーザモードでは S は無視する（別バンクも復元も扱わない）。
pub fn ldm_stm<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let p = (word >> 24) & 1 != 0;
    let u = (word >> 23) & 1 != 0;
    let w = (word >> 21) & 1 != 0;
    let l = (word >> 20) & 1 != 0;
    let rn = ((word >> 16) & 0xf) as u8;
    let list = word & 0xffff;
    if list == 0 {
        return Err(unimpl(b));
    }
    let base = rd(b, rn, pc);
    let n = list.count_ones();
    // 最初の転送アドレス。以降は 4 ずつ昇順。レジスタは番号の昇順で並ぶ。
    let first: i64 = match (u, p) {
        (true, false) => 0,                      // IA
        (true, true) => 4,                       // IB
        (false, false) => -4 * i64::from(n) + 4, // DA
        (false, true) => -4 * i64::from(n),      // DB
    };
    let __h68 = k32(b, first as u32);

    let start = b.add(base, __h68);
    if l {
        // 書き戻しを先に済ませる（rn がリスト内ならロード値が勝つ）。
        if w {
            let __h69 = k32(b, if u { 4 * n } else { 0u32.wrapping_sub(4 * n) });

            let wb = b.add(base, __h69);
            b.set(Gpr(rn).state(), wb);
        }
        let mut addr = start;
        let mut pc_v: Option<B::V<W32>> = None;
        for r in 0u8..16 {
            if list & (1 << r) != 0 {
                let __h70 = a64(b, addr);

                let v = b.load::<W32>(__h70, DATA_READ)?;
                if r == 15 {
                    pc_v = Some(v);
                } else {
                    b.set(Gpr(r).state(), v);
                }
                let __h71 = k32(b, 4);

                addr = b.add(addr, __h71);
            }
        }
        if let Some(v) = pc_v {
            wr(b, 15, v);
        }
    } else {
        // ストアは古い rn 値を使う（書き戻しは後）。
        let mut addr = start;
        for r in 0u8..16 {
            if list & (1 << r) != 0 {
                let v = rd(b, r, pc);
                let __h72 = a64(b, addr);

                b.store::<W32>(__h72, v, DATA_WRITE)?;
                let __h73 = k32(b, 4);

                addr = b.add(addr, __h73);
            }
        }
        if w {
            let __h74 = k32(b, if u { 4 * n } else { 0u32.wrapping_sub(4 * n) });

            let wb = b.add(base, __h74);
            b.set(Gpr(rn).state(), wb);
        }
    }
    Ok(())
}

// ---- 分岐 ----

/// B/BL。`link` は BL か。ターゲットは pc+8+符号拡張(imm24<<2)。
pub fn b_bl<B: Backend>(b: &mut B, pc: u64, word: u32, link: bool) -> Flow<B> {
    let imm = (word & 0xff_ffff) as i32;
    let off = i64::from((imm << 8) >> 6); // <<2 済みの符号拡張
    let tgt = pc.wrapping_add(8).wrapping_add(off as u64);
    if link {
        let lr = k32(b, pc.wrapping_add(4) as u32);
        b.set(Gpr(14).state(), lr);
    }
    let __h75 = k64(b, tgt);

    b.jump(__h75);
    Ok(())
}

/// BX/BLX（レジスタ）。bit0 の Thumb 遷移は扱わない（落として ARM のまま）。
pub fn bx<B: Backend>(b: &mut B, pc: u64, rm: u8, link: bool) -> Flow<B> {
    let v = rd(b, rm, pc);
    let __h76 = k32(b, !1u32);

    let a = b.and(v, __h76);
    if link {
        let lr = k32(b, pc.wrapping_add(4) as u32);
        b.set(Gpr(14).state(), lr);
    }
    let __h77 = a64(b, a);

    b.jump(__h77);
    Ok(())
}

/// BLX 即値（無条件領域）。H ビットの半語オフセットは整列に丸める。
pub fn blx_imm<B: Backend>(b: &mut B, pc: u64, word: u32) -> Flow<B> {
    let imm = (word & 0xff_ffff) as i32;
    let off = i64::from((imm << 8) >> 6);
    let tgt = pc.wrapping_add(8).wrapping_add(off as u64) & !3;
    let lr = k32(b, pc.wrapping_add(4) as u32);
    b.set(Gpr(14).state(), lr);
    let __h78 = k64(b, tgt);

    b.jump(__h78);
    Ok(())
}

/// SWP/SWPB。Rd=[15:12]、Rm=[3:0]、Rn=[19:16]。
pub fn swp<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let byte = (word >> 22) & 1 != 0;
    let rn = ((word >> 16) & 0xf) as u8;
    let rd_n = ((word >> 12) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let __h89 = rd(b, rn, pc);

    let addr = a64(b, __h89);
    let v = rd(b, rm, pc);
    if byte {
        let old = b.load::<polyisa_sem::W8>(addr, DATA_READ)?;
        let v8 = b.trunc::<W32, polyisa_sem::W8>(v);
        b.store::<polyisa_sem::W8>(addr, v8, DATA_WRITE)?;
        let v32 = b.zext::<polyisa_sem::W8, W32>(old);
        wr(b, rd_n, v32);
    } else {
        let old = b.load::<W32>(addr, DATA_READ)?;
        b.store::<W32>(addr, v, DATA_WRITE)?;
        wr(b, rd_n, old);
    }
    Ok(())
}

/// LDREX/STREX 系。bits[24:20] が種類。
/// フィールド：Rn=[19:16]、Rd(status or dest)=[15:12]、Rt=[3:0]。
/// ldrex 系は [15:12] が宛先、strex 系は [15:12] がステータス・[3:0] が値。
pub fn excl<B: Backend>(b: &mut B, word: u32, pc: u64) -> Flow<B> {
    let op = (word >> 20) & 0x1f;
    let rn = ((word >> 16) & 0xf) as u8;
    let rd_n = ((word >> 12) & 0xf) as u8;
    let rm = (word & 0xf) as u8;
    let __h90 = rd(b, rn, pc);

    let addr = a64(b, __h90);
    match op {
        // strex
        0x18 => {
            let v = rd(b, rm, pc);
            let ok = b.store_conditional::<W32>(addr, v, SC_ACC)?;
            let __h91 = k32(b, 0);
            let __h92 = k32(b, 1);

            let r = b.select::<W32>(ok, __h91, __h92);
            b.set(Gpr(rd_n).state(), r);
        }
        // ldrex
        0x19 => {
            let v = b.load_reserved::<W32>(addr, LR_ACC)?;
            wr(b, rd_n, v);
        }
        // strexd：値は [3:0] とその次。
        0x1a => {
            let lo = rd(b, rm, pc);
            let hi = rd(b, rm + 1, pc);
            let lo64 = b.zext::<W32, W64>(lo);
            let hi64 = b.zext::<W32, W64>(hi);
            let __h93 = k64(b, 32);
            let __h94 = b.shl(hi64, __h93);

            let v = b.or(lo64, __h94);
            let ok = b.store_conditional::<W64>(addr, v, SC_ACC)?;
            let __h95 = k32(b, 0);
            let __h96 = k32(b, 1);

            let r = b.select::<W32>(ok, __h95, __h96);
            b.set(Gpr(rd_n).state(), r);
        }
        // ldrexd：宛先は [15:12] とその次。
        0x1b => {
            let v = b.load_reserved::<W64>(addr, LR_ACC)?;
            let lo = b.trunc::<W64, W32>(v);
            let __h97 = k64(b, 32);
            let __h98 = b.shr_l(v, __h97);

            let hi = b.trunc::<W64, W32>(__h98);
            wr(b, rd_n, lo);
            wr(b, rd_n + 1, hi);
        }
        // strexb
        0x1c => {
            let v = rd(b, rm, pc);
            let v8 = b.trunc::<W32, polyisa_sem::W8>(v);
            let ok = b.store_conditional::<polyisa_sem::W8>(addr, v8, SC_ACC)?;
            let __h99 = k32(b, 0);
            let __h100 = k32(b, 1);

            let r = b.select::<W32>(ok, __h99, __h100);
            b.set(Gpr(rd_n).state(), r);
        }
        // ldrexb
        0x1d => {
            let v = b.load_reserved::<polyisa_sem::W8>(addr, LR_ACC)?;
            let v = b.zext::<polyisa_sem::W8, W32>(v);
            wr(b, rd_n, v);
        }
        // strexh
        0x1e => {
            let v = rd(b, rm, pc);
            let v16 = b.trunc::<W32, polyisa_sem::W16>(v);
            let ok = b.store_conditional::<polyisa_sem::W16>(addr, v16, SC_ACC)?;
            let __h101 = k32(b, 0);
            let __h102 = k32(b, 1);

            let r = b.select::<W32>(ok, __h101, __h102);
            b.set(Gpr(rd_n).state(), r);
        }
        // ldrexh
        _ => {
            let v = b.load_reserved::<polyisa_sem::W16>(addr, LR_ACC)?;
            let v = b.zext::<polyisa_sem::W16, W32>(v);
            wr(b, rd_n, v);
        }
    }
    Ok(())
}

/// 無条件領域のコプロセッサ（cp2_*）。LDC2/STC2/CDP2/MCR2/MRC2。
pub fn cp2<B: Backend>(b: &mut B, word: u32) -> Flow<B> {
    let _ = word;
    Err(unimpl(b))
}

/// 無条件ヒント（PLD/PLI/DMB/DSB/ISB/CLREX）。実行時は no-op。
/// CLREX は単一スレッドでは効果を持たない。
pub fn uncond_hint<B: Backend>(_b: &mut B, word: u32) -> Flow<B> {
    let _ = word;
    Ok(())
}
