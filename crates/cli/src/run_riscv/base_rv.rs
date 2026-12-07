// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V の基本整数命令（I）・乗除算（M）・原子的命令（A）・CSR・フェンスの実行である。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_riscv::Insn;
use polyisa_guest_riscv::sem::{self, Csr, Gpr};

use super::{Outcome, imm_i, imm_s, imm_u, off_b, off_j};

pub(super) fn exec(
    env: &mut BareEnv,
    insn: Insn,
    word: u32,
    rv32: bool,
) -> Option<Result<(), Outcome>> {
    let r = |b: u32, lo: u32| ((word >> lo) & ((1u32 << b) - 1)) as u8;
    let rd = Gpr(r(5, 7));
    let rs1 = Gpr(r(5, 15));
    let rs2 = Gpr(r(5, 20));
    let csr = Csr(((word >> 20) & 0xfff) as u16);
    let ok = match insn {
        Insn::Add => {
            if rv32 {
                env.step(|b| sem::add_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::add(b, rd, rs1, rs2))
            }
        }
        Insn::Addi => {
            if rv32 {
                env.step(|b| sem::addi_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::addi(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Addiw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::addiw(b, rd, rs1, imm_i(word)))
        }
        Insn::Lui => {
            if rv32 {
                env.step(|b| sem::lui_rv32(b, rd, imm_u(word)))
            } else {
                env.step(|b| sem::lui(b, rd, imm_u(word)))
            }
        }
        Insn::Auipc => {
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::auipc_rv32(b, rd, pc, imm_u(word)))
            } else {
                env.step(|b| sem::auipc(b, rd, pc, imm_u(word)))
            }
        }
        Insn::Jal => {
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::jal_rv32(b, rd, pc, off_j(word)))
            } else {
                env.step(|b| sem::jal(b, rd, pc, off_j(word)))
            }
        }
        Insn::Jalr => {
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::jalr_rv32(b, rd, rs1, pc, imm_i(word)))
            } else {
                env.step(|b| sem::jalr(b, rd, rs1, pc, imm_i(word)))
            }
        }
        Insn::Beq => {
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::beq_rv32(b, rs1, rs2, pc, off_b(word)))
            } else {
                env.step(|b| sem::beq(b, rs1, rs2, pc, off_b(word)))
            }
        }
        Insn::Bne => {
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::bne_rv32(b, rs1, rs2, pc, off_b(word)))
            } else {
                env.step(|b| sem::bne(b, rs1, rs2, pc, off_b(word)))
            }
        }
        Insn::Beqi => {
            let pc = env.pc;
            let cimm = rs2.0;
            if rv32 {
                env.step(|b| sem::beqi_rv32(b, rs1, cimm, pc, off_b(word)))
            } else {
                env.step(|b| sem::beqi(b, rs1, cimm, pc, off_b(word)))
            }
        }
        Insn::Bnei => {
            let pc = env.pc;
            let cimm = rs2.0;
            if rv32 {
                env.step(|b| sem::bnei_rv32(b, rs1, cimm, pc, off_b(word)))
            } else {
                env.step(|b| sem::bnei(b, rs1, cimm, pc, off_b(word)))
            }
        }
        Insn::Blt => {
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::blt_rv32(b, rs1, rs2, pc, off_b(word)))
            } else {
                env.step(|b| sem::blt(b, rs1, rs2, pc, off_b(word)))
            }
        }
        Insn::Bge => {
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::bge_rv32(b, rs1, rs2, pc, off_b(word)))
            } else {
                env.step(|b| sem::bge(b, rs1, rs2, pc, off_b(word)))
            }
        }
        Insn::Bltu => {
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::bltu_rv32(b, rs1, rs2, pc, off_b(word)))
            } else {
                env.step(|b| sem::bltu(b, rs1, rs2, pc, off_b(word)))
            }
        }
        Insn::Bgeu => {
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::bgeu_rv32(b, rs1, rs2, pc, off_b(word)))
            } else {
                env.step(|b| sem::bgeu(b, rs1, rs2, pc, off_b(word)))
            }
        }
        Insn::Lb => {
            if rv32 {
                env.step(|b| sem::lb_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::lb(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Lh => {
            if rv32 {
                env.step(|b| sem::lh_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::lh(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Lw => {
            if rv32 {
                env.step(|b| sem::lw_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::lw(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Ld => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::ld(b, rd, rs1, imm_i(word)))
        }
        Insn::Lbu => {
            if rv32 {
                env.step(|b| sem::lbu_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::lbu(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Lhu => {
            if rv32 {
                env.step(|b| sem::lhu_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::lhu(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Lwu => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::lwu(b, rd, rs1, imm_i(word)))
        }
        Insn::Sb => {
            if rv32 {
                env.step(|b| sem::sb_rv32(b, rs1, rs2, imm_s(word)))
            } else {
                env.step(|b| sem::sb(b, rs1, rs2, imm_s(word)))
            }
        }
        Insn::Sh => {
            if rv32 {
                env.step(|b| sem::sh_rv32(b, rs1, rs2, imm_s(word)))
            } else {
                env.step(|b| sem::sh(b, rs1, rs2, imm_s(word)))
            }
        }
        Insn::Sw => {
            if rv32 {
                env.step(|b| sem::sw_rv32(b, rs1, rs2, imm_s(word)))
            } else {
                env.step(|b| sem::sw(b, rs1, rs2, imm_s(word)))
            }
        }
        Insn::Sd => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sd(b, rs1, rs2, imm_s(word)))
        }
        Insn::Slli => {
            if rv32 {
                env.step(|b| sem::slli_rv32(b, rd, rs1, ((word >> 20) & 63) as u64))
            } else {
                env.step(|b| sem::slli(b, rd, rs1, ((word >> 20) & 63) as u64))
            }
        }
        Insn::Srli => {
            if rv32 {
                env.step(|b| sem::srli_rv32(b, rd, rs1, ((word >> 20) & 63) as u64))
            } else {
                env.step(|b| sem::srli(b, rd, rs1, ((word >> 20) & 63) as u64))
            }
        }
        Insn::Srai => {
            if rv32 {
                env.step(|b| sem::srai_rv32(b, rd, rs1, ((word >> 20) & 63) as u64))
            } else {
                env.step(|b| sem::srai(b, rd, rs1, ((word >> 20) & 63) as u64))
            }
        }
        Insn::Sub => {
            if rv32 {
                env.step(|b| sem::sub_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::sub(b, rd, rs1, rs2))
            }
        }
        // W 接尾辞（RV64 のみ）。RV32 では不正命令相当として拒否する。
        Insn::Addw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::addw(b, rd, rs1, rs2))
        }
        Insn::Subw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::subw(b, rd, rs1, rs2))
        }
        Insn::Sllw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sllw(b, rd, rs1, rs2))
        }
        Insn::Srlw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::srlw(b, rd, rs1, rs2))
        }
        Insn::Sraw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sraw(b, rd, rs1, rs2))
        }
        Insn::Slliw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::slliw(b, rd, rs1, ((word >> 20) & 31) as u64))
        }
        Insn::Srliw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::srliw(b, rd, rs1, ((word >> 20) & 31) as u64))
        }
        Insn::Sraiw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sraiw(b, rd, rs1, ((word >> 20) & 31) as u64))
        }
        Insn::Sll => {
            if rv32 {
                env.step(|b| sem::sll_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::sll(b, rd, rs1, rs2))
            }
        }
        Insn::Slt => {
            if rv32 {
                env.step(|b| sem::slt_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::slt(b, rd, rs1, rs2))
            }
        }
        Insn::Sltu => {
            if rv32 {
                env.step(|b| sem::sltu_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::sltu(b, rd, rs1, rs2))
            }
        }
        Insn::Xor => {
            if rv32 {
                env.step(|b| sem::xor_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::xor(b, rd, rs1, rs2))
            }
        }
        Insn::Or => {
            if rv32 {
                env.step(|b| sem::or_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::or(b, rd, rs1, rs2))
            }
        }
        Insn::And => {
            if rv32 {
                env.step(|b| sem::and_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::and(b, rd, rs1, rs2))
            }
        }
        Insn::Sra => {
            if rv32 {
                env.step(|b| sem::sra_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::sra(b, rd, rs1, rs2))
            }
        }
        Insn::Srl => {
            if rv32 {
                env.step(|b| sem::srl_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::srl(b, rd, rs1, rs2))
            }
        }
        Insn::Slti => {
            if rv32 {
                env.step(|b| sem::slti_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::slti(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Sltiu => {
            if rv32 {
                env.step(|b| sem::sltiu_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::sltiu(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Mul => {
            if rv32 {
                env.step(|b| sem::mul_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::mul(b, rd, rs1, rs2))
            }
        }
        Insn::Mulh => {
            if rv32 {
                env.step(|b| sem::mulh_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::mulh(b, rd, rs1, rs2))
            }
        }
        Insn::Mulhsu => {
            if rv32 {
                env.step(|b| sem::mulhsu_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::mulhsu(b, rd, rs1, rs2))
            }
        }
        Insn::Mulhu => {
            if rv32 {
                env.step(|b| sem::mulhu_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::mulhu(b, rd, rs1, rs2))
            }
        }
        Insn::Div => {
            if rv32 {
                env.step(|b| sem::div_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::div(b, rd, rs1, rs2))
            }
        }
        Insn::Divu => {
            if rv32 {
                env.step(|b| sem::divu_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::divu(b, rd, rs1, rs2))
            }
        }
        Insn::Rem => {
            if rv32 {
                env.step(|b| sem::rem_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::rem(b, rd, rs1, rs2))
            }
        }
        Insn::Remu => {
            if rv32 {
                env.step(|b| sem::remu_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::remu(b, rd, rs1, rs2))
            }
        }
        Insn::Mulw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::mulw(b, rd, rs1, rs2))
        }
        Insn::Divw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::divw(b, rd, rs1, rs2))
        }
        Insn::Divuw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::divuw(b, rd, rs1, rs2))
        }
        Insn::Remw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::remw(b, rd, rs1, rs2))
        }
        Insn::Remuw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::remuw(b, rd, rs1, rs2))
        }
        // A 原子命令。W 接尾辞は RV32 でも使い、アドレスは包む。
        // D 接尾辞は RV64 のみ。
        Insn::LrW => {
            if rv32 {
                env.step(|b| sem::lr_w_rv32(b, rd, rs1, 0))
            } else {
                env.step(|b| sem::lr_w(b, rd, rs1, 0))
            }
        }
        Insn::ScW => {
            if rv32 {
                env.step(|b| sem::sc_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::sc_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmocasB => {
            if rv32 {
                env.step(|b| sem::amocas_b_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amocas_b(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmocasH => {
            if rv32 {
                env.step(|b| sem::amocas_h_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amocas_h(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmocasW => {
            if rv32 {
                env.step(|b| sem::amocas_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amocas_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmocasD => {
            if rv32 {
                env.step(|b| sem::amocas_d_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amocas_d(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmocasQ => env.step(|b| sem::amocas_q(b, rd, rs1, rs2, 0)),
        Insn::AmoswapB => {
            if rv32 {
                env.step(|b| sem::amoswap_b_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoswap_b(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoswapH => {
            if rv32 {
                env.step(|b| sem::amoswap_h_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoswap_h(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoaddB => {
            if rv32 {
                env.step(|b| sem::amoadd_b_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoadd_b(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoaddH => {
            if rv32 {
                env.step(|b| sem::amoadd_h_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoadd_h(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoxorB => {
            if rv32 {
                env.step(|b| sem::amoxor_b_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoxor_b(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoxorH => {
            if rv32 {
                env.step(|b| sem::amoxor_h_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoxor_h(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoandB => {
            if rv32 {
                env.step(|b| sem::amoand_b_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoand_b(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoandH => {
            if rv32 {
                env.step(|b| sem::amoand_h_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoand_h(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoorB => {
            if rv32 {
                env.step(|b| sem::amoor_b_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoor_b(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoorH => {
            if rv32 {
                env.step(|b| sem::amoor_h_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoor_h(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmominB => {
            if rv32 {
                env.step(|b| sem::amomin_b_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amomin_b(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmominH => {
            if rv32 {
                env.step(|b| sem::amomin_h_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amomin_h(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmomaxB => {
            if rv32 {
                env.step(|b| sem::amomax_b_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amomax_b(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmomaxH => {
            if rv32 {
                env.step(|b| sem::amomax_h_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amomax_h(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmominuB => {
            if rv32 {
                env.step(|b| sem::amominu_b_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amominu_b(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmominuH => {
            if rv32 {
                env.step(|b| sem::amominu_h_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amominu_h(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmomaxuB => {
            if rv32 {
                env.step(|b| sem::amomaxu_b_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amomaxu_b(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmomaxuH => {
            if rv32 {
                env.step(|b| sem::amomaxu_h_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amomaxu_h(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoswapW => {
            if rv32 {
                env.step(|b| sem::amoswap_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoswap_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoaddW => {
            if rv32 {
                env.step(|b| sem::amoadd_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoadd_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoxorW => {
            if rv32 {
                env.step(|b| sem::amoxor_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoxor_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoandW => {
            if rv32 {
                env.step(|b| sem::amoand_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoand_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmoorW => {
            if rv32 {
                env.step(|b| sem::amoor_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amoor_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmominW => {
            if rv32 {
                env.step(|b| sem::amomin_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amomin_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmomaxW => {
            if rv32 {
                env.step(|b| sem::amomax_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amomax_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmominuW => {
            if rv32 {
                env.step(|b| sem::amominu_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amominu_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::AmomaxuW => {
            if rv32 {
                env.step(|b| sem::amomaxu_w_rv32(b, rd, rs1, rs2, 0))
            } else {
                env.step(|b| sem::amomaxu_w(b, rd, rs1, rs2, 0))
            }
        }
        Insn::LrD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::lr_d(b, rd, rs1, 0))
        }
        Insn::ScD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sc_d(b, rd, rs1, rs2, 0))
        }
        Insn::AmoswapD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::amoswap_d(b, rd, rs1, rs2, 0))
        }
        Insn::AmoaddD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::amoadd_d(b, rd, rs1, rs2, 0))
        }
        Insn::AmoxorD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::amoxor_d(b, rd, rs1, rs2, 0))
        }
        Insn::AmoandD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::amoand_d(b, rd, rs1, rs2, 0))
        }
        Insn::AmoorD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::amoor_d(b, rd, rs1, rs2, 0))
        }
        Insn::AmominD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::amomin_d(b, rd, rs1, rs2, 0))
        }
        Insn::AmomaxD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::amomax_d(b, rd, rs1, rs2, 0))
        }
        Insn::AmominuD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::amominu_d(b, rd, rs1, rs2, 0))
        }
        Insn::AmomaxuD => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::amomaxu_d(b, rd, rs1, rs2, 0))
        }
        Insn::Xori => {
            if rv32 {
                env.step(|b| sem::xori_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::xori(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Ori => {
            if rv32 {
                env.step(|b| sem::ori_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::ori(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Andi => {
            if rv32 {
                env.step(|b| sem::andi_rv32(b, rd, rs1, imm_i(word)))
            } else {
                env.step(|b| sem::andi(b, rd, rs1, imm_i(word)))
            }
        }
        Insn::Csrrw => {
            let pc = env.pc;
            env.step(|b| sem::csrrw(b, rd, rs1, csr, pc))
        }
        Insn::Csrrs => {
            let pc = env.pc;
            env.step(|b| sem::csrrs(b, rd, rs1, csr, pc))
        }
        Insn::Csrrc => {
            let pc = env.pc;
            env.step(|b| sem::csrrc(b, rd, rs1, csr, pc))
        }
        Insn::Csrrwi => {
            let pc = env.pc;
            env.step(|b| sem::csrrwi(b, rd, ((word >> 15) & 31) as u64, csr, pc))
        }
        Insn::Csrrsi => {
            let pc = env.pc;
            env.step(|b| sem::csrrsi(b, rd, ((word >> 15) & 31) as u64, csr, pc))
        }
        Insn::Csrrci => {
            let pc = env.pc;
            env.step(|b| sem::csrrci(b, rd, ((word >> 15) & 31) as u64, csr, pc))
        }
        Insn::Fence => env.step(sem::fence),
        Insn::FenceI => env.step(sem::fence_i),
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
