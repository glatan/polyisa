// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V の浮動小数点命令（F/D/Zfh/Zfbfmin）の実行である。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_riscv::Insn;
use polyisa_guest_riscv::sem::{self, Fpr, Gpr};

use super::{Outcome, imm_i, imm_s, resolve_rm};

pub(super) fn exec(
    env: &mut BareEnv,
    insn: Insn,
    word: u32,
    rv32: bool,
) -> Option<Result<(), Outcome>> {
    let r = |b: u32, lo: u32| ((word >> lo) & ((1u32 << b) - 1)) as u8;
    let rd = Gpr(r(5, 7));
    let rs1 = Gpr(r(5, 15));
    let fd = Fpr(r(5, 7));
    let fs1 = Fpr(r(5, 15));
    let fs2 = Fpr(r(5, 20));
    let fs3 = Fpr(r(5, 27));
    let ok = match insn {
        // F 単精度。
        Insn::FaddH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fadd_h(b, fd, fs1, fs2, rm))
        }
        Insn::FsubH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fsub_h(b, fd, fs1, fs2, rm))
        }
        Insn::FmulH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fmul_h(b, fd, fs1, fs2, rm))
        }
        Insn::FdivH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fdiv_h(b, fd, fs1, fs2, rm))
        }
        Insn::FsqrtH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fsqrt_h(b, fd, fs1, rm))
        }
        Insn::FmaddH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fmadd_h(b, fd, fs1, fs2, fs3, rm))
        }
        Insn::FmsubH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fmsub_h(b, fd, fs1, fs2, fs3, rm))
        }
        Insn::FnmsubH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fnmsub_h(b, fd, fs1, fs2, fs3, rm))
        }
        Insn::FnmaddH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fnmadd_h(b, fd, fs1, fs2, fs3, rm))
        }
        Insn::FsgnjH => env.step(|b| sem::fsgnj_h(b, fd, fs1, fs2)),
        Insn::FsgnjnH => env.step(|b| sem::fsgnjn_h(b, fd, fs1, fs2)),
        Insn::FsgnjxH => env.step(|b| sem::fsgnjx_h(b, fd, fs1, fs2)),
        Insn::FminH => env.step(|b| sem::fmin_h(b, fd, fs1, fs2)),
        Insn::FmaxH => env.step(|b| sem::fmax_h(b, fd, fs1, fs2)),
        Insn::FeqH => env.step(|b| sem::feq_h(b, rd, fs1, fs2)),
        Insn::FltH => env.step(|b| sem::flt_h(b, rd, fs1, fs2)),
        Insn::FleH => env.step(|b| sem::fle_h(b, rd, fs1, fs2)),
        Insn::FclassH => env.step(|b| sem::fclass_h(b, rd, fs1)),
        Insn::FcvtWH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_w_h(b, rd, fs1, rm))
        }
        Insn::FcvtWuH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_wu_h(b, rd, fs1, rm))
        }
        Insn::FcvtLH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_l_h(b, rd, fs1, rm))
        }
        Insn::FcvtLuH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_lu_h(b, rd, fs1, rm))
        }
        Insn::FcvtHW => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_h_w(b, fd, rs1, rm))
        }
        Insn::FcvtHWu => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_h_wu(b, fd, rs1, rm))
        }
        Insn::FcvtHL => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_h_l(b, fd, rs1, rm))
        }
        Insn::FcvtHLu => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_h_lu(b, fd, rs1, rm))
        }
        Insn::Flh => env.step(|b| sem::flh(b, fd, rs1, imm_i(word))),
        Insn::Fsh => env.step(|b| sem::fsh(b, rs1, fs2, imm_s(word))),
        Insn::FcvtSBf16 => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_s_bf16(b, fd, fs1, rm))
        }
        Insn::FcvtBf16S => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_bf16_s(b, fd, fs1, rm))
        }
        Insn::FcvtSH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_s_h(b, fd, fs1, rm))
        }
        Insn::FcvtHS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_h_s(b, fd, fs1, rm))
        }
        Insn::FcvtDH => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_d_h(b, fd, fs1, rm))
        }
        Insn::FcvtHD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_h_d(b, fd, fs1, rm))
        }
        Insn::FmvXH => env.step(|b| sem::fmv_x_h(b, rd, fs1)),
        Insn::FmvHX => env.step(|b| sem::fmv_h_x(b, fd, rs1)),
        Insn::Flw => {
            if rv32 {
                env.step(|b| sem::flw_rv32(b, fd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::flw(b, fd, rs1, imm_i(word)))
            }
        }
        Insn::Fsw => {
            if rv32 {
                env.step(|b| sem::fsw_rv32(b, rs1, fs2, imm_s(word)))
            } else {
                env.step(|b| sem::fsw(b, rs1, fs2, imm_s(word)))
            }
        }
        Insn::FaddS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fadd_s(b, fd, fs1, fs2, rm))
        }
        Insn::FsubS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fsub_s(b, fd, fs1, fs2, rm))
        }
        Insn::FmulS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fmul_s(b, fd, fs1, fs2, rm))
        }
        Insn::FdivS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fdiv_s(b, fd, fs1, fs2, rm))
        }
        Insn::FsqrtS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fsqrt_s(b, fd, fs1, rm))
        }
        Insn::FsgnjS => env.step(|b| sem::fsgnj_s(b, fd, fs1, fs2)),
        Insn::FsgnjnS => env.step(|b| sem::fsgnjn_s(b, fd, fs1, fs2)),
        Insn::FsgnjxS => env.step(|b| sem::fsgnjx_s(b, fd, fs1, fs2)),
        Insn::FminS => env.step(|b| sem::fmin_s(b, fd, fs1, fs2)),
        Insn::FmaxS => env.step(|b| sem::fmax_s(b, fd, fs1, fs2)),
        Insn::FeqS => env.step(|b| sem::feq_s(b, rd, fs1, fs2)),
        Insn::FltS => env.step(|b| sem::flt_s(b, rd, fs1, fs2)),
        Insn::FleS => env.step(|b| sem::fle_s(b, rd, fs1, fs2)),
        Insn::FclassS => env.step(|b| sem::fclass_s(b, rd, fs1)),
        Insn::FcvtWS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_w_s(b, rd, fs1, rm))
        }
        Insn::FcvtWuS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_wu_s(b, rd, fs1, rm))
        }
        Insn::FcvtLS => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_l_s(b, rd, fs1, rm))
        }
        Insn::FcvtLuS => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_lu_s(b, rd, fs1, rm))
        }
        Insn::FmvXW => env.step(|b| sem::fmv_x_w(b, rd, fs1)),
        Insn::FcvtSW => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_s_w(b, fd, rs1, rm))
        }
        Insn::FcvtSWu => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_s_wu(b, fd, rs1, rm))
        }
        Insn::FcvtSL => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_s_l(b, fd, rs1, rm))
        }
        Insn::FcvtSLu => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_s_lu(b, fd, rs1, rm))
        }
        Insn::FmvWX => env.step(|b| sem::fmv_w_x(b, fd, rs1)),
        Insn::FmaddS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fmadd_s(b, fd, fs1, fs2, fs3, rm))
        }
        Insn::FmsubS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fmsub_s(b, fd, fs1, fs2, fs3, rm))
        }
        Insn::FnmsubS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fnmsub_s(b, fd, fs1, fs2, fs3, rm))
        }
        Insn::FnmaddS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fnmadd_s(b, fd, fs1, fs2, fs3, rm))
        }
        // D 倍精度。
        Insn::Fld => {
            if rv32 {
                env.step(|b| sem::fld_rv32(b, fd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::fld(b, fd, rs1, imm_i(word)))
            }
        }
        Insn::Fsd => {
            if rv32 {
                env.step(|b| sem::fsd_rv32(b, rs1, fs2, imm_s(word)))
            } else {
                env.step(|b| sem::fsd(b, rs1, fs2, imm_s(word)))
            }
        }
        Insn::FaddD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fadd_d(b, fd, fs1, fs2, rm))
        }
        Insn::FsubD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fsub_d(b, fd, fs1, fs2, rm))
        }
        Insn::FmulD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fmul_d(b, fd, fs1, fs2, rm))
        }
        Insn::FdivD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fdiv_d(b, fd, fs1, fs2, rm))
        }
        Insn::FsqrtD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fsqrt_d(b, fd, fs1, rm))
        }
        Insn::FsgnjD => env.step(|b| sem::fsgnj_d(b, fd, fs1, fs2)),
        Insn::FsgnjnD => env.step(|b| sem::fsgnjn_d(b, fd, fs1, fs2)),
        Insn::FsgnjxD => env.step(|b| sem::fsgnjx_d(b, fd, fs1, fs2)),
        Insn::FminD => env.step(|b| sem::fmin_d(b, fd, fs1, fs2)),
        Insn::FmaxD => env.step(|b| sem::fmax_d(b, fd, fs1, fs2)),
        Insn::FeqD => env.step(|b| sem::feq_d(b, rd, fs1, fs2)),
        Insn::FltD => env.step(|b| sem::flt_d(b, rd, fs1, fs2)),
        Insn::FleD => env.step(|b| sem::fle_d(b, rd, fs1, fs2)),
        Insn::FclassD => env.step(|b| sem::fclass_d(b, rd, fs1)),
        Insn::FcvtWD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_w_d(b, rd, fs1, rm))
        }
        Insn::FcvtWuD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_wu_d(b, rd, fs1, rm))
        }
        Insn::FcvtLD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_l_d(b, rd, fs1, rm))
        }
        Insn::FcvtLuD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_lu_d(b, rd, fs1, rm))
        }
        Insn::FmvXD => env.step(|b| sem::fmv_x_d(b, rd, fs1)),
        Insn::FcvtDW => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_d_w(b, fd, rs1, rm))
        }
        Insn::FcvtDWu => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_d_wu(b, fd, rs1, rm))
        }
        Insn::FcvtDL => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_d_l(b, fd, rs1, rm))
        }
        Insn::FcvtDLu => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_d_lu(b, fd, rs1, rm))
        }
        Insn::FmvDX => env.step(|b| sem::fmv_d_x(b, fd, rs1)),
        Insn::FcvtSD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_s_d(b, fd, fs1, rm))
        }
        Insn::FcvtDS => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fcvt_d_s(b, fd, fs1, rm))
        }
        Insn::FmaddD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fmadd_d(b, fd, fs1, fs2, fs3, rm))
        }
        Insn::FmsubD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fmsub_d(b, fd, fs1, fs2, fs3, rm))
        }
        Insn::FnmsubD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fnmsub_d(b, fd, fs1, fs2, fs3, rm))
        }
        Insn::FnmaddD => {
            let rm = resolve_rm(env, ((word >> 12) & 7) as u8);
            env.step(|b| sem::fnmadd_d(b, fd, fs1, fs2, fs3, rm))
        }
        _ => return None,
    };
    if ok.is_err() {
        Some(Err(Outcome::Unimplemented {
            pc: env.pc,
            word: u128::from(word),
        }))
    } else {
        Some(Ok(()))
    }
}
