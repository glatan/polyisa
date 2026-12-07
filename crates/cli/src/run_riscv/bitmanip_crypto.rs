// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V のビット操作（B）・暗号（Zk）・キャッシュ管理（Zicbo）・条件選択（Zicond）命令の実行である。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_riscv::Insn;
use polyisa_guest_riscv::sem::{self, Gpr};

use super::{Outcome, imm_i};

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
    let ok = match insn {
        Insn::CboInval | Insn::CboClean | Insn::CboFlush => env.step(|b| sem::cbo_mgmt(b, rs1)),
        Insn::CboZero => {
            if rv32 {
                env.step(|b| sem::cbo_zero_rv32(b, rs1))
            } else {
                env.step(|b| sem::cbo_zero(b, rs1))
            }
        }
        Insn::MopR0 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR1 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR2 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR3 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR4 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR5 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR6 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR7 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR8 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR9 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR10 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR11 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR12 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR13 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR14 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR15 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR16 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR17 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR18 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR19 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR20 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR21 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR22 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR23 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR24 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR25 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR26 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR27 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR28 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR29 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR30 => env.step(|b| sem::mop(b, rd)),
        Insn::MopR31 => env.step(|b| sem::mop(b, rd)),
        Insn::MopRr0 => env.step(|b| sem::mop(b, rd)),
        Insn::MopRr1 => env.step(|b| sem::mop(b, rd)),
        Insn::MopRr2 => env.step(|b| sem::mop(b, rd)),
        Insn::MopRr3 => env.step(|b| sem::mop(b, rd)),
        Insn::MopRr4 => env.step(|b| sem::mop(b, rd)),
        Insn::MopRr5 => env.step(|b| sem::mop(b, rd)),
        Insn::MopRr6 => env.step(|b| sem::mop(b, rd)),
        Insn::MopRr7 => env.step(|b| sem::mop(b, rd)),
        Insn::AddUw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::add_uw(b, rd, rs1, rs2))
        }
        Insn::Sh1add => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sh1add(b, rd, rs1, rs2))
        }
        Insn::Sh2add => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sh2add(b, rd, rs1, rs2))
        }
        Insn::Sh3add => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sh3add(b, rd, rs1, rs2))
        }
        Insn::Sh1addUw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sh1add_uw(b, rd, rs1, rs2))
        }
        Insn::Sh2addUw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sh2add_uw(b, rd, rs1, rs2))
        }
        Insn::Sh3addUw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sh3add_uw(b, rd, rs1, rs2))
        }
        Insn::Andn => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::andn(b, rd, rs1, rs2))
        }
        Insn::Orn => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::orn(b, rd, rs1, rs2))
        }
        Insn::Xnor => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::xnor(b, rd, rs1, rs2))
        }
        Insn::Max => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::max(b, rd, rs1, rs2))
        }
        Insn::Maxu => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::maxu(b, rd, rs1, rs2))
        }
        Insn::Min => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::min(b, rd, rs1, rs2))
        }
        Insn::Minu => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::minu(b, rd, rs1, rs2))
        }
        Insn::Rol => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::rol(b, rd, rs1, rs2))
        }
        Insn::Rolw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::rolw(b, rd, rs1, rs2))
        }
        Insn::Ror => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::ror(b, rd, rs1, rs2))
        }
        Insn::Rorw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::rorw(b, rd, rs1, rs2))
        }
        Insn::Aes64ds => env.step(|b| sem::aes64ds(b, rd, rs1, rs2)),
        Insn::Aes64dsm => env.step(|b| sem::aes64dsm(b, rd, rs1, rs2)),
        Insn::Aes64es => env.step(|b| sem::aes64es(b, rd, rs1, rs2)),
        Insn::Aes64esm => env.step(|b| sem::aes64esm(b, rd, rs1, rs2)),
        Insn::Aes64im => env.step(|b| sem::aes64im(b, rd, rs1)),
        Insn::Aes64ks2 => env.step(|b| sem::aes64ks2(b, rd, rs1, rs2)),
        Insn::Aes64ks1i0 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 0)),
        Insn::Aes64ks1i1 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 1)),
        Insn::Aes64ks1i2 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 2)),
        Insn::Aes64ks1i3 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 3)),
        Insn::Aes64ks1i4 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 4)),
        Insn::Aes64ks1i5 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 5)),
        Insn::Aes64ks1i6 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 6)),
        Insn::Aes64ks1i7 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 7)),
        Insn::Aes64ks1i8 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 8)),
        Insn::Aes64ks1i9 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 9)),
        Insn::Aes64ks1i10 => env.step(|b| sem::aes64ks1i(b, rd, rs1, 10)),
        Insn::Sm4ed0 => env.step(|b| sem::sm4ed(b, rd, rs1, rs2, 0)),
        Insn::Sm4ed1 => env.step(|b| sem::sm4ed(b, rd, rs1, rs2, 1)),
        Insn::Sm4ed2 => env.step(|b| sem::sm4ed(b, rd, rs1, rs2, 2)),
        Insn::Sm4ed3 => env.step(|b| sem::sm4ed(b, rd, rs1, rs2, 3)),
        Insn::Sm4ks0 => env.step(|b| sem::sm4ks(b, rd, rs1, rs2, 0)),
        Insn::Sm4ks1 => env.step(|b| sem::sm4ks(b, rd, rs1, rs2, 1)),
        Insn::Sm4ks2 => env.step(|b| sem::sm4ks(b, rd, rs1, rs2, 2)),
        Insn::Sm4ks3 => env.step(|b| sem::sm4ks(b, rd, rs1, rs2, 3)),
        Insn::Sm3p0 => env.step(|b| sem::sm3p0(b, rd, rs1)),
        Insn::Sm3p1 => env.step(|b| sem::sm3p1(b, rd, rs1)),
        Insn::Sha256sig0 => env.step(|b| sem::sha256sig0(b, rd, rs1)),
        Insn::Sha256sig1 => env.step(|b| sem::sha256sig1(b, rd, rs1)),
        Insn::Sha256sum0 => env.step(|b| sem::sha256sum0(b, rd, rs1)),
        Insn::Sha256sum1 => env.step(|b| sem::sha256sum1(b, rd, rs1)),
        Insn::Sha512sig0 => env.step(|b| sem::sha512sig0(b, rd, rs1)),
        Insn::Sha512sig1 => env.step(|b| sem::sha512sig1(b, rd, rs1)),
        Insn::Sha512sum0 => env.step(|b| sem::sha512sum0(b, rd, rs1)),
        Insn::Sha512sum1 => env.step(|b| sem::sha512sum1(b, rd, rs1)),
        Insn::Xperm4 => {
            if rv32 {
                env.step(|b| sem::xperm4_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::xperm4(b, rd, rs1, rs2))
            }
        }
        Insn::Xperm8 => {
            if rv32 {
                env.step(|b| sem::xperm8_rv32(b, rd, rs1, rs2))
            } else {
                env.step(|b| sem::xperm8(b, rd, rs1, rs2))
            }
        }
        Insn::Pack => env.step(|b| sem::pack(b, rd, rs1, rs2)),
        Insn::Packh => env.step(|b| sem::packh(b, rd, rs1, rs2)),
        Insn::Packw => env.step(|b| sem::packw(b, rd, rs1, rs2)),
        Insn::Brev8 => env.step(|b| sem::brev8(b, rd, rs1)),
        Insn::Clmul => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::clmul(b, rd, rs1, rs2))
        }
        Insn::Clmulh => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::clmulh(b, rd, rs1, rs2))
        }
        Insn::Clmulr => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::clmulr(b, rd, rs1, rs2))
        }
        Insn::Bclr => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::bclr(b, rd, rs1, rs2))
        }
        Insn::Bext => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::bext(b, rd, rs1, rs2))
        }
        Insn::Binv => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::binv(b, rd, rs1, rs2))
        }
        Insn::Bset => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::bset(b, rd, rs1, rs2))
        }
        Insn::SlliUw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::slli_uw(b, rd, rs1, imm_i(word) as u64))
        }
        Insn::Rori => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::rori(b, rd, rs1, imm_i(word) as u64))
        }
        Insn::Roriw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::roriw(b, rd, rs1, imm_i(word) as u64))
        }
        Insn::Bclri => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::bclri(b, rd, rs1, imm_i(word) as u64))
        }
        Insn::Bexti => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::bexti(b, rd, rs1, imm_i(word) as u64))
        }
        Insn::Binvi => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::binvi(b, rd, rs1, imm_i(word) as u64))
        }
        Insn::Bseti => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::bseti(b, rd, rs1, imm_i(word) as u64))
        }
        Insn::Clz => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::clz(b, rd, rs1))
        }
        Insn::Clzw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::clzw(b, rd, rs1))
        }
        Insn::Ctz => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::ctz(b, rd, rs1))
        }
        Insn::Ctzw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::ctzw(b, rd, rs1))
        }
        Insn::Cpop => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::cpop(b, rd, rs1))
        }
        Insn::Cpopw => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::cpopw(b, rd, rs1))
        }
        Insn::OrcB => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::orc_b(b, rd, rs1))
        }
        Insn::Rev8 => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::rev8(b, rd, rs1))
        }
        Insn::SextB => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sext_b(b, rd, rs1))
        }
        Insn::SextH => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::sext_h(b, rd, rs1))
        }
        Insn::ZextH => {
            if rv32 {
                return Some(Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                }));
            }
            env.step(|b| sem::zext_h(b, rd, rs1))
        }
        Insn::CzeroEqz => env.step(|b| sem::czero_eqz(b, rd, rs1, rs2)),
        Insn::CzeroNez => env.step(|b| sem::czero_nez(b, rd, rs1, rs2)),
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
