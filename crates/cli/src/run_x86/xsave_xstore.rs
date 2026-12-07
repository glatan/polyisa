// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! XSAVEC・XRSTOR 圧縮形式および XSTORE 乱数命令の具体実行である。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::Backend;

use super::amx_ace::{amx_mem_exit, amx_ud};

/// XSAVEC（0F C7 /4）。標準 XSAVE と同じ成分を、RFBM にある
/// 拡張成分だけを 64 バイト整列で詰める圧縮レイアウトで書く。
/// XINUSE の省略最適化はせず、選択成分は使用中として保存する。
pub(super) fn xsavec_step(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    mode: u8,
) -> Option<Result<(), InterpExit>> {
    if md.insn != polyisa_guest_x86::Insn::XsavecMem {
        return None;
    }
    Some(xsavec_exec(env, md, next_rip, seg, eip, mode))
}

fn xsavec_w64(env: &mut BareEnv, a: u64, v: u64) -> Result<(), InterpExit> {
    env.backend
        .mem
        .write(VirtAddr(a), &v.to_le_bytes())
        .map_err(|e| amx_mem_exit(a, e))
}

fn xsavec_w128(env: &mut BareEnv, a: u64, v: u128) -> Result<(), InterpExit> {
    env.backend
        .mem
        .write(VirtAddr(a), &v.to_le_bytes())
        .map_err(|e| amx_mem_exit(a, e))
}

fn xsavec_exec(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    mode: u8,
) -> Result<(), InterpExit> {
    use polyisa_guest_x86::{decode, sem, sem_ea};
    use polyisa_sem::Backend;
    let rm = decode::rm_of(&mut env.backend, md, next_rip, seg, false, false);
    let decode::Rm::Mem { a, .. } = rm else {
        return Err(amx_ud(eip));
    };
    let lo = u64::from(env.backend.get(polyisa_guest_x86::sem::Gpr(0).state()));
    let hi = u64::from(env.backend.get(polyisa_guest_x86::sem::Gpr(2).state()));
    let mask = ((hi << 32) | lo) & env.backend.get(sem::xcr0_ref());
    let b = &mut env.backend;
    sem_ea::fxsave_area(b, a, None, mode, mask & 1 != 0, mask & 2 != 0)?;
    // XSTATE_BV と XCOMP_BV。圧縮形式は bit63、下位は RFBM∩XCR0。
    xsavec_w64(env, a + 512, mask)?;
    xsavec_w64(env, a + 520, (1u64 << 63) | mask)?;
    // leaf D の ECX[1] どおり、AMX 成分だけを 64 バイト整列する。
    // YMMH・AVX-512 成分は直前成分の直後に置く。
    let mut off = 576u64;
    let mut put =
        |env: &mut BareEnv,
         bit: u64,
         size: u64,
         write: &mut dyn FnMut(&mut BareEnv, u64) -> Result<(), InterpExit>| {
            if mask & (1u64 << bit) == 0 {
                return Ok(());
            }
            if bit >= 17 {
                off = off.next_multiple_of(64);
            }
            write(env, a + off)?;
            off += size;
            Ok(())
        };
    put(env, 2, 0x100, &mut |env, base| {
        for i in 0..16u8 {
            let v = env.backend.get(sem::ymm_hi_ref(sem::Xmm(i)));
            xsavec_w128(env, base + u64::from(i) * 16, v)?;
        }
        Ok(())
    })?;
    put(env, 5, 0x40, &mut |env, base| {
        for i in 0..8u8 {
            let v = env.backend.get(sem::kref(i));
            xsavec_w64(env, base + u64::from(i) * 8, v)?;
        }
        Ok(())
    })?;
    put(env, 6, 0x200, &mut |env, base| {
        for r in 0..16u8 {
            for part in 2..4usize {
                let v = env.backend.get(sem::zreg_ref(r, part));
                xsavec_w128(env, base + u64::from(r) * 32 + (part as u64 - 2) * 16, v)?;
            }
        }
        Ok(())
    })?;
    put(env, 7, 0x400, &mut |env, base| {
        for r in 16..32u8 {
            for part in 0..4usize {
                let v = env.backend.get(sem::zreg_ref(r, part));
                xsavec_w128(env, base + u64::from(r - 16) * 64 + part as u64 * 16, v)?;
            }
        }
        Ok(())
    })?;
    put(env, 17, 0x40, &mut |env, base| {
        for i in 0..8usize {
            let v = env.backend.get(sem::tilecfg_qref(i));
            xsavec_w64(env, base + i as u64 * 8, v)?;
        }
        Ok(())
    })?;
    put(env, 18, 0x2000, &mut |env, base| {
        for i in 0..1024usize {
            let v = env.backend.get(sem::tmm_qref(i));
            xsavec_w64(env, base + i as u64 * 8, v)?;
        }
        Ok(())
    })?;
    put(env, 19, 0x80, &mut |env, base| {
        for i in 0..16u8 {
            let v = env.backend.get(sem::x_ref(sem::Gpr(16 + i)));
            xsavec_w64(env, base + u64::from(i) * 8, v)?;
        }
        Ok(())
    })?;
    put(env, 20, 0x80, &mut |env, base| {
        for i in 0..16usize {
            let v = env.backend.get(sem::scaledata_qref(i));
            xsavec_w64(env, base + i as u64 * 8, v)?;
        }
        Ok(())
    })
}

/// XSAVEC が書く圧縮形式かどうかをヘッダで調べ、必要なら
/// XRSTOR を圧縮レイアウトとして実行する。標準形式なら None を
/// 返して既存の IR 実装へ任せる。
pub(super) fn xrstorc_step(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    mode: u8,
) -> Option<Result<(), InterpExit>> {
    if md.insn != polyisa_guest_x86::Insn::Xrstor {
        return None;
    }
    let rm = polyisa_guest_x86::decode::rm_of(&mut env.backend, md, next_rip, seg, false, false);
    let polyisa_guest_x86::decode::Rm::Mem { a, .. } = rm else {
        return Some(Err(amx_ud(eip)));
    };
    match xsavec_r64(env, a + 520) {
        Ok(xcomp) if xcomp & (1u64 << 63) != 0 => {
            Some(xrstorc_exec(env, md, next_rip, seg, eip, mode, xcomp))
        }
        Ok(_) => None,
        Err(e) => Some(Err(e)),
    }
}

fn xsavec_r64(env: &mut BareEnv, a: u64) -> Result<u64, InterpExit> {
    let acc = Access {
        endian: Endian::Le,
        align: Align::Unaligned,
        kind: AccessKind::DataRead,
    };
    let mut v = [0u8; 8];
    env.backend
        .mem
        .read(VirtAddr(a), &mut v, acc)
        .map_err(|e| amx_mem_exit(a, e))?;
    Ok(u64::from_le_bytes(v))
}

fn xsavec_r128(env: &mut BareEnv, a: u64) -> Result<u128, InterpExit> {
    let acc = Access {
        endian: Endian::Le,
        align: Align::Unaligned,
        kind: AccessKind::DataRead,
    };
    let mut v = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(a), &mut v, acc)
        .map_err(|e| amx_mem_exit(a, e))?;
    Ok(u128::from_le_bytes(v))
}

/// polyisa が保存する圧縮成分のサイズ。未知成分は XCOMP_SUPP に
/// 含めていないので、正規の XCR0 では発生しない。
fn xsavec_size(bit: u64) -> u64 {
    match bit {
        2 => 0x100,
        5 => 0x40,
        6 => 0x200,
        7 => 0x400,
        17 => 0x40,
        18 => 0x2000,
        19 => 0x80,
        20 => 0x80,
        _ => 0,
    }
}

/// XCOMP_BV が示す圧縮レイアウトでの成分オフセット。成分は昇順に
/// 並び、polyisa が CPUID で報告するものは 64 バイト整列を要求する。
fn xsavec_offset(xcomp: u64, bit: u64) -> u64 {
    let mut off = 576u64;
    for b in 2..=bit {
        if xcomp & (1u64 << b) == 0 {
            continue;
        }
        if b >= 17 {
            off = off.next_multiple_of(64);
        }
        if b == bit {
            return off;
        }
        off += xsavec_size(b);
    }
    off
}

fn xrstorc_exec(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
    next_rip: u64,
    seg: u64,
    eip: u32,
    mode: u8,
    xcomp: u64,
) -> Result<(), InterpExit> {
    use polyisa_guest_x86::{decode, sem, sem_ea};
    use polyisa_sem::Backend;
    let rm = decode::rm_of(&mut env.backend, md, next_rip, seg, false, false);
    let decode::Rm::Mem { a, .. } = rm else {
        return Err(amx_ud(eip));
    };
    let xbv = xsavec_r64(env, a + 512)?;
    let lo = u64::from(env.backend.get(sem::Gpr(0).state()));
    let hi = u64::from(env.backend.get(sem::Gpr(2).state()));
    let mask = ((hi << 32) | lo) & env.backend.get(sem::xcr0_ref());
    let rst = mask & xbv;
    let ini = mask & !xbv;
    let b = &mut env.backend;
    sem_ea::fxrstor_area(b, a, None, mode, rst, ini)?;
    // YMMH。
    let off = xsavec_offset(xcomp, 2);
    if rst & 4 != 0 {
        for i in 0..16u8 {
            let v = xsavec_r128(env, a + off + u64::from(i) * 16)?;
            env.backend.set(sem::ymm_hi_ref(sem::Xmm(i)), v);
        }
    } else if ini & 4 != 0 {
        for i in 0..16u8 {
            env.backend.set(sem::ymm_hi_ref(sem::Xmm(i)), 0);
        }
    }
    // opmask。
    let off = xsavec_offset(xcomp, 5);
    if rst & (1 << 5) != 0 {
        for i in 0..8u8 {
            let v = xsavec_r64(env, a + off + u64::from(i) * 8)?;
            env.backend.set(sem::kref(i), v);
        }
    } else if ini & (1 << 5) != 0 {
        for i in 0..8u8 {
            env.backend.set(sem::kref(i), 0);
        }
    }
    // ZMM_Hi256 / Hi16_ZMM。
    for (bit, first, last, parts, stride) in [
        (6u64, 0u8, 16u8, 2..4usize, 32u64),
        (7, 16, 32, 0..4usize, 64),
    ] {
        let off = xsavec_offset(xcomp, bit);
        if rst & (1 << bit) != 0 {
            for r in first..last {
                for part in parts.clone() {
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
                    let v = xsavec_r128(env, a + off + row * stride + poff * 16)?;
                    env.backend.set(sem::zreg_ref(r, part), v);
                }
            }
        } else if ini & (1 << bit) != 0 {
            for r in first..last {
                for part in parts.clone() {
                    env.backend.set(sem::zreg_ref(r, part), 0);
                }
            }
        }
    }
    // AMX tilecfg/tiledata。
    let off = xsavec_offset(xcomp, 17);
    if rst & (1 << 17) != 0 {
        for i in 0..8usize {
            let v = xsavec_r64(env, a + off + i as u64 * 8)?;
            env.backend.set(sem::tilecfg_qref(i), v);
        }
    } else if ini & (1 << 17) != 0 {
        for i in 0..8usize {
            env.backend.set(sem::tilecfg_qref(i), 0);
        }
    }
    let off = xsavec_offset(xcomp, 18);
    if rst & (1 << 18) != 0 {
        for i in 0..1024usize {
            let v = xsavec_r64(env, a + off + i as u64 * 8)?;
            env.backend.set(sem::tmm_qref(i), v);
        }
    } else if ini & (1 << 18) != 0 {
        for i in 0..1024usize {
            env.backend.set(sem::tmm_qref(i), 0);
        }
    }
    // APX EGPR。圧縮形式では成分番号順なので AMX の後ろに来る。
    let off = xsavec_offset(xcomp, 19);
    if rst & (1 << 19) != 0 {
        for i in 0..16u8 {
            let v = xsavec_r64(env, a + off + u64::from(i) * 8)?;
            env.backend.set(sem::x_ref(sem::Gpr(16 + i)), v);
        }
    } else if ini & (1 << 19) != 0 {
        for i in 0..16u8 {
            env.backend.set(sem::x_ref(sem::Gpr(16 + i)), 0);
        }
    }
    // ACE SCALEDATA。初期値は全バイト 0x7f。
    let off = xsavec_offset(xcomp, 20);
    if rst & (1 << 20) != 0 {
        for i in 0..16usize {
            let v = xsavec_r64(env, a + off + i as u64 * 8)?;
            env.backend.set(sem::scaledata_qref(i), v);
        }
    } else if ini & (1 << 20) != 0 {
        for i in 0..16usize {
            env.backend
                .set(sem::scaledata_qref(i), 0x7f7f_7f7f_7f7f_7f7f);
        }
    }
    Ok(())
}

/// XSTORE/REP XSTORE（VIA PadLock RNG）。真の entropy source は
/// 持たないので、RDRAND と同じ splitmix64 の決定的列を使う。
/// plain 形は EDX[1:0] の品質選択に従って 8/4/2/1 バイトを返す。
fn xstore_exec(env: &mut BareEnv, md: &polyisa_guest_x86::MapDec) -> Result<(), InterpExit> {
    use polyisa_guest_x86::{Insn, sem};
    let rep = matches!(md.insn, Insn::RepXstore);
    let rdx: u64 = sem::read64(&mut env.backend, sem::Gpr(2));
    let quality = rdx & 3;
    let chunk = match quality {
        0 => 8usize,
        1 => 4,
        2 => 2,
        _ => 1,
    };
    let rcx: u64 = sem::read64(&mut env.backend, sem::Gpr(1));
    let mut rdi: u64 = sem::read64(&mut env.backend, sem::Gpr(7));
    let mut state: u64 = env.backend.get(sem::rand_state_ref());
    let seed = u64::from(env.backend.param::<polyisa_guest_x86::RandSeedParam>());
    let mut next32 = || {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state.wrapping_add(seed);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        z as u32
    };
    if rep {
        // REP XSTORE は quality ごとに n=8/4/2/1 バイトを 1 回分と
        // して生成し、各回を q=0 では 8 バイト、それ以外では 4 バイト
        // の store で書く。要求数が n で割り切れないときも最後の
        // 1 回分を生成するため、最大 7 バイト先まで書き、RDI も
        // 生成バイト数だけ進む。
        let n = 8usize >> quality;
        let store_n = if quality == 0 { 8 } else { 4 };
        let mut left = rcx;
        while left != 0 {
            let mut bytes = [0u8; 8];
            let mut off = 0usize;
            while off < n {
                let x = next32().to_le_bytes();
                let take = (n - off).min(4);
                bytes[off..off + take].copy_from_slice(&x[..take]);
                off += take;
            }
            env.backend
                .mem
                .write(VirtAddr(rdi), &bytes[..store_n])
                .map_err(|e| amx_mem_exit(rdi, e))?;
            rdi = rdi.wrapping_add(n as u64);
            left = left.saturating_sub(n as u64);
        }
        sem::write64(&mut env.backend, sem::Gpr(1), 0);
    } else {
        // quality 2/3 では残りの 4 バイト store を 0 で埋める。
        // quality 0 は 8 バイト（2 stores）、1 は 4 バイトを返す。
        let mut bytes = [0u8; 8];
        let mut off = 0usize;
        while off < chunk {
            let x = next32().to_le_bytes();
            let n = (chunk - off).min(4);
            bytes[off..off + n].copy_from_slice(&x[..n]);
            off += n;
        }
        let store_n = if chunk >= 4 { chunk.min(8) } else { 4 };
        env.backend
            .mem
            .write(VirtAddr(rdi), &bytes[..store_n])
            .map_err(|e| amx_mem_exit(rdi, e))?;
        rdi = rdi.wrapping_add(chunk as u64);
        sem::write64(&mut env.backend, sem::Gpr(0), chunk as u64);
    }
    env.backend.set(sem::rand_state_ref(), state);
    sem::write64(&mut env.backend, sem::Gpr(7), rdi);
    sem::write64(&mut env.backend, sem::Gpr(2), quality);
    Ok(())
}

pub(super) fn xstore_step(
    env: &mut BareEnv,
    md: &polyisa_guest_x86::MapDec,
) -> Option<Result<(), InterpExit>> {
    use polyisa_guest_x86::Insn;
    if matches!(md.insn, Insn::Xstore | Insn::RepXstore) {
        Some(xstore_exec(env, md))
    } else {
        None
    }
}
