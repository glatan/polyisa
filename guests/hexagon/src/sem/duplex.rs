// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon の duplex subinstruction（13 ビット語）意味論である。

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_sem::{Backend as _, W8, W16, W32, W64};

use super::control::dealloc_to;
use super::state::{Ctx, DRD, DWR, dxp, dxr, dxr_get, jump, pkt_pw, pkt_w, r_get, sext, ximm};
use crate::{Insn, packet};

pub(super) fn exec_duplex(
    b: &mut InterpBackend,
    insn: Insn,
    ops: &[u64],
    cx: &Ctx,
) -> Result<(), InterpExit> {
    match insn {
        // ---- duplex subinsn（13 ビット語）----
        Insn::DxL1Memw => {
            let ea = dxr_get(b, ops[1]).wrapping_add((ops[2] as u32) << 2);
            let v = b.load::<W32>(u64::from(ea), DRD)?;
            pkt_w(b, dxr(ops[0]), v);
        }
        Insn::DxL1Memub => {
            let ea = dxr_get(b, ops[1]).wrapping_add(ops[2] as u32);
            let v = b.load::<W8>(u64::from(ea), DRD)?;
            pkt_w(b, dxr(ops[0]), u32::from(v));
        }
        Insn::DxL2Memh => {
            let ea = dxr_get(b, ops[1]).wrapping_add((ops[2] as u32) << 1);
            let v = b.load::<W16>(u64::from(ea), DRD)?;
            pkt_w(b, dxr(ops[0]), sext(u64::from(v), 16));
        }
        Insn::DxL2Memuh => {
            let ea = dxr_get(b, ops[1]).wrapping_add((ops[2] as u32) << 1);
            let v = b.load::<W16>(u64::from(ea), DRD)?;
            pkt_w(b, dxr(ops[0]), u32::from(v));
        }
        Insn::DxL2Memb => {
            let ea = dxr_get(b, ops[1]).wrapping_add(ops[2] as u32);
            let v = b.load::<W8>(u64::from(ea), DRD)?;
            pkt_w(b, dxr(ops[0]), sext(u64::from(v), 8));
        }
        Insn::DxL2Ldwsp => {
            let ea = r_get(b, 29).wrapping_add((ops[1] as u32) << 2);
            let v = b.load::<W32>(u64::from(ea), DRD)?;
            pkt_w(b, dxr(ops[0]), v);
        }
        Insn::DxL2Lddsp => {
            let ea = r_get(b, 29).wrapping_add((ops[1] as u32) << 3);
            let v = b.load::<W64>(u64::from(ea), DRD)?;
            let lo = dxp(ops[0]);
            pkt_w(b, lo, v as u32);
            pkt_w(b, lo + 1, (v >> 32) as u32);
        }
        Insn::DxL2Jumpr => jump(b, r_get(b, 31)),
        // frame 系（HX7）。duplex の deallocframe/dealloc_return は
        // `r31:30 = ...(r30)` 相当、allocframe は Rx=r29 固定。
        Insn::DxL2Deallocframe => dealloc_to(b, 30, 30, false)?,
        Insn::DxL2Deallocret => dealloc_to(b, 30, 30, true)?,
        Insn::DxS2Allocframe => {
            let frame = (ops[0] as u32) << 3;
            let ea = r_get(b, 29).wrapping_sub(8);
            let pair = u64::from(r_get(b, 30)) | (u64::from(r_get(b, 31)) << 32);
            b.store::<W64>(u64::from(ea), pair, DWR)?;
            pkt_w(b, 30, ea);
            pkt_w(b, 29, ea.wrapping_sub(frame));
        }
        Insn::DxS1Memw => {
            let ea = dxr_get(b, ops[0]).wrapping_add((ops[2] as u32) << 2);
            b.store::<W32>(u64::from(ea), dxr_get(b, ops[1]), DWR)?;
        }
        Insn::DxS1Memb => {
            let ea = dxr_get(b, ops[0]).wrapping_add(ops[2] as u32);
            b.store::<W8>(u64::from(ea), dxr_get(b, ops[1]) as u8, DWR)?;
        }
        Insn::DxS2Memh => {
            let ea = dxr_get(b, ops[0]).wrapping_add((ops[2] as u32) << 1);
            b.store::<W16>(u64::from(ea), dxr_get(b, ops[1]) as u16, DWR)?;
        }
        Insn::DxS2Stwsp => {
            let ea = r_get(b, 29).wrapping_add((ops[1] as u32) << 2);
            b.store::<W32>(u64::from(ea), dxr_get(b, ops[0]), DWR)?;
        }
        Insn::DxS2Stdsp => {
            let ea = r_get(b, 29).wrapping_add(sext(ops[1], 6) << 3);
            let lo = dxp(ops[0]);
            let v = u64::from(r_get(b, lo)) | (u64::from(r_get(b, lo + 1)) << 32);
            b.store::<W64>(u64::from(ea), v, DWR)?;
        }
        Insn::DxS2Stwi => {
            let ea = dxr_get(b, ops[0]).wrapping_add((ops[1] as u32) << 2);
            b.store::<W32>(u64::from(ea), ops[2] as u32, DWR)?;
        }
        Insn::DxS2Stbi => {
            let ea = dxr_get(b, ops[0]).wrapping_add(ops[1] as u32);
            b.store::<W8>(u64::from(ea), ops[2] as u8, DWR)?;
        }
        Insn::DxAAddi => {
            let x = dxr(ops[0]);
            pkt_w(b, x, r_get(b, x).wrapping_add(ximm(cx.ext, ops[1], 0, 7)));
        }
        Insn::DxAUimm => {
            let v = match cx.ext {
                Some(e) => packet::apply_ext(e, ops[1] as u32 & 0x3f),
                None => ops[1] as u32,
            };
            pkt_w(b, dxr(ops[0]), v);
        }
        Insn::DxASpadd => pkt_w(
            b,
            dxr(ops[0]),
            r_get(b, 29).wrapping_add((ops[1] as u32) << 2),
        ),
        Insn::DxAMov => pkt_w(b, dxr(ops[0]), dxr_get(b, ops[1])),
        Insn::DxAAdd1 => pkt_w(b, dxr(ops[0]), dxr_get(b, ops[1]).wrapping_add(1)),
        Insn::DxAAnd1 => pkt_w(b, dxr(ops[0]), dxr_get(b, ops[1]) & 1),
        Insn::DxASub1 => pkt_w(b, dxr(ops[0]), dxr_get(b, ops[1]).wrapping_sub(1)),
        Insn::DxASxth => pkt_w(b, dxr(ops[0]), sext(dxr_get(b, ops[1]) as u64, 16)),
        Insn::DxASxtb => pkt_w(b, dxr(ops[0]), sext(dxr_get(b, ops[1]) as u64, 8)),
        Insn::DxAZxth => pkt_w(b, dxr(ops[0]), dxr_get(b, ops[1]) & 0xffff),
        Insn::DxAZxtb => pkt_w(b, dxr(ops[0]), dxr_get(b, ops[1]) & 0xff),
        Insn::DxAAddr => {
            let d = dxr(ops[0]);
            pkt_w(b, d, r_get(b, d).wrapping_add(dxr_get(b, ops[1])));
        }
        Insn::DxACmpeq => {
            let v = dxr_get(b, ops[0]) == ops[1] as u32;
            pkt_pw(b, 0, if v { 0xff } else { 0 });
        }
        Insn::DxAClr => {
            // dprd=0 は無条件の `Rd=#-1`、述語選択形は条件クリア
            // （dot-if の判定は冒頭で済み）。
            let v = if ops[1] == 0 { u32::MAX } else { 0 };
            pkt_w(b, dxr(ops[0]), v);
        }
        Insn::DxACombi => {
            let lo = dxp(ops[0]);
            pkt_w(b, lo, ops[2] as u32);
            pkt_w(b, lo + 1, ops[1] as u32);
        }
        Insn::DxAComb0 => {
            let lo = dxp(ops[0]);
            pkt_w(b, lo, dxr_get(b, ops[1]));
            pkt_w(b, lo + 1, 0);
        }
        Insn::DxAComb1 => {
            let lo = dxp(ops[0]);
            pkt_w(b, lo, 0);
            pkt_w(b, lo + 1, dxr_get(b, ops[1]));
        }
        _ => unreachable!(),
    }
    Ok(())
}
