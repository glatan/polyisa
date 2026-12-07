// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! MIPS の命令実行ディスパッチ・遅延スロット/ロード遅延制御およびレジスタ/フェッチ補助である。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
use polyisa_guest_mips::Insn;
use polyisa_guest_mips::sem::{self, Gpr};
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::{Backend as _, ExceptionKind, GuestException};

use super::{Effect, MipsModel, Stop};

pub(super) fn exec(
    env: &mut BareEnv,
    insn: Insn,
    word: u32,
    pc: u64,
    model: MipsModel,
    in_slot: bool,
) -> Result<Effect, Stop> {
    let rs = field_reg(word, 21);
    let rt = field_reg(word, 16);
    let rd = field_reg(word, 11);
    let fs = ((word >> 11) & 31) as u8;
    let ft = ((word >> 16) & 31) as u8;
    let fd = ((word >> 6) & 31) as u8;
    let imm = (word as i16) as i32;
    let shamt = (word >> 6) & 31;
    let none = Effect {
        wrote: None,
        delayed: None,
    };
    match insn {
        Insn::Addu => step(env, in_slot, |b| sem::addu(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Subu => step(env, in_slot, |b| sem::subu(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::And => step(env, in_slot, |b| sem::and(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Or => step(env, in_slot, |b| sem::or(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Sll => step(env, in_slot, |b| sem::sll(b, rd, rt, shamt)).map(|()| wrote(rd)),
        Insn::Srl => step(env, in_slot, |b| sem::srl(b, rd, rt, shamt)).map(|()| wrote(rd)),
        Insn::Sra => step(env, in_slot, |b| sem::sra(b, rd, rt, shamt)).map(|()| wrote(rd)),
        Insn::Sllv => step(env, in_slot, |b| sem::sllv(b, rd, rt, rs)).map(|()| wrote(rd)),
        Insn::Srlv => step(env, in_slot, |b| sem::srlv(b, rd, rt, rs)).map(|()| wrote(rd)),
        Insn::Srav => step(env, in_slot, |b| sem::srav(b, rd, rt, rs)).map(|()| wrote(rd)),
        Insn::Add => step(env, in_slot, |b| sem::add(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Sub => step(env, in_slot, |b| sem::sub(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Xor => step(env, in_slot, |b| sem::xor(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Nor => step(env, in_slot, |b| sem::nor(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Slt => step(env, in_slot, |b| sem::slt(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Sltu => step(env, in_slot, |b| sem::sltu(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Addi => step(env, in_slot, |b| sem::addi(b, rt, rs, imm)).map(|()| wrote(rt)),
        Insn::Addiu => step(env, in_slot, |b| sem::addiu(b, rt, rs, imm)).map(|()| wrote(rt)),
        Insn::Slti => step(env, in_slot, |b| sem::slti(b, rt, rs, imm)).map(|()| wrote(rt)),
        Insn::Sltiu => step(env, in_slot, |b| sem::sltiu(b, rt, rs, imm)).map(|()| wrote(rt)),
        Insn::Andi => {
            step(env, in_slot, |b| sem::andi(b, rt, rs, imm as u16 as u32)).map(|()| wrote(rt))
        }
        Insn::Ori => {
            step(env, in_slot, |b| sem::ori(b, rt, rs, imm as u16 as u32)).map(|()| wrote(rt))
        }
        Insn::Xori => {
            step(env, in_slot, |b| sem::xori(b, rt, rs, imm as u16 as u32)).map(|()| wrote(rt))
        }
        Insn::Lui => step(env, in_slot, |b| sem::lui(b, rt, imm as u16 as u32)).map(|()| wrote(rt)),
        Insn::Mult => step(env, in_slot, |b| sem::mult(b, rs, rt)).map(|()| none),
        Insn::Multu => step(env, in_slot, |b| sem::multu(b, rs, rt)).map(|()| none),
        Insn::Div => step(env, in_slot, |b| sem::div(b, rs, rt)).map(|()| none),
        Insn::Divu => step(env, in_slot, |b| sem::divu(b, rs, rt)).map(|()| none),
        Insn::Mfhi => step(env, in_slot, |b| sem::mfhi(b, rd)).map(|()| wrote(rd)),
        Insn::Mflo => step(env, in_slot, |b| sem::mflo(b, rd)).map(|()| wrote(rd)),
        Insn::Mthi => step(env, in_slot, |b| sem::mthi(b, rs)).map(|()| none),
        Insn::Mtlo => step(env, in_slot, |b| sem::mtlo(b, rs)).map(|()| none),
        Insn::Lw => load_word(env, rt, rs, imm, model, in_slot),
        Insn::Lb => load_gpr(env, rt, model, in_slot, |b| {
            sem::lb(b, rt, rs, imm, model.endian)
        }),
        Insn::Lbu => load_gpr(env, rt, model, in_slot, |b| {
            sem::lbu(b, rt, rs, imm, model.endian)
        }),
        Insn::Lh => load_gpr(env, rt, model, in_slot, |b| {
            sem::lh(b, rt, rs, imm, model.endian)
        }),
        Insn::Lhu => load_gpr(env, rt, model, in_slot, |b| {
            sem::lhu(b, rt, rs, imm, model.endian)
        }),
        Insn::Lwl => load_gpr(env, rt, model, in_slot, |b| {
            sem::lwl(b, rt, rs, imm, model.endian)
        }),
        Insn::Lwr => load_gpr(env, rt, model, in_slot, |b| {
            sem::lwr(b, rt, rs, imm, model.endian)
        }),
        Insn::Sw => step(env, in_slot, |b| {
            sem::sw_endian(b, rt, rs, imm, model.endian)
        })
        .map(|()| none),
        Insn::Sb => step(env, in_slot, |b| sem::sb(b, rt, rs, imm, model.endian)).map(|()| none),
        Insn::Sh => step(env, in_slot, |b| sem::sh(b, rt, rs, imm, model.endian)).map(|()| none),
        Insn::Swl => step(env, in_slot, |b| sem::swl(b, rt, rs, imm, model.endian)).map(|()| none),
        Insn::Swr => step(env, in_slot, |b| sem::swr(b, rt, rs, imm, model.endian)).map(|()| none),
        Insn::Beq => step(env, in_slot, |b| sem::beq_delay(b, rs, rt, pc, imm)).map(|()| none),
        Insn::Bne => step(env, in_slot, |b| sem::bne_delay(b, rs, rt, pc, imm)).map(|()| none),
        Insn::Blez => step(env, in_slot, |b| sem::blez_delay(b, rs, pc, imm)).map(|()| none),
        Insn::Bgtz => step(env, in_slot, |b| sem::bgtz_delay(b, rs, pc, imm)).map(|()| none),
        Insn::Bltz => step(env, in_slot, |b| sem::bltz_delay(b, rs, pc, imm)).map(|()| none),
        Insn::Bgez => step(env, in_slot, |b| sem::bgez_delay(b, rs, pc, imm)).map(|()| none),
        Insn::Bltzal => {
            step(env, in_slot, |b| sem::bltzal_delay(b, rs, pc, imm)).map(|()| wrote(Gpr(31)))
        }
        Insn::Beql => step(env, in_slot, |b| sem::beql_delay(b, rs, rt, pc, imm)).map(|()| none),
        Insn::Bnel => step(env, in_slot, |b| sem::bnel_delay(b, rs, rt, pc, imm)).map(|()| none),
        Insn::Blezl => step(env, in_slot, |b| sem::blezl_delay(b, rs, pc, imm)).map(|()| none),
        Insn::Bgtzl => step(env, in_slot, |b| sem::bgtzl_delay(b, rs, pc, imm)).map(|()| none),
        Insn::Bltzl => step(env, in_slot, |b| sem::bltzl_delay(b, rs, pc, imm)).map(|()| none),
        Insn::Bgezl => step(env, in_slot, |b| sem::bgezl_delay(b, rs, pc, imm)).map(|()| none),
        Insn::Bltzall => {
            step(env, in_slot, |b| sem::bltzall_delay(b, rs, pc, imm)).map(|()| wrote(Gpr(31)))
        }
        Insn::Bgezall => {
            step(env, in_slot, |b| sem::bgezall_delay(b, rs, pc, imm)).map(|()| wrote(Gpr(31)))
        }
        Insn::Bgezal => {
            step(env, in_slot, |b| sem::bgezal_delay(b, rs, pc, imm)).map(|()| wrote(Gpr(31)))
        }
        Insn::J => {
            let target = j_target(pc, word, model.is64);
            step(env, in_slot, |b| sem::j_delay(b, target)).map(|()| none)
        }
        Insn::Jal => {
            let target = j_target(pc, word, model.is64);
            step(env, in_slot, |b| sem::jal_delay(b, pc, target)).map(|()| wrote(Gpr(31)))
        }
        Insn::Jr => step(env, in_slot, |b| sem::jr_delay(b, rs, model.is64)).map(|()| none),
        Insn::Jalr => {
            step(env, in_slot, |b| sem::jalr_delay(b, rd, rs, pc, model.is64)).map(|()| wrote(rd))
        }
        Insn::Syscall => step(env, in_slot, sem::syscall).map(|()| none),
        Insn::Break => step(env, in_slot, sem::break_).map(|()| none),
        Insn::Beqzalc => {
            step(env, in_slot, |b| sem::beqzalc(b, rs, rt, pc, imm)).map(|()| Effect {
                wrote: Some(31),
                delayed: None,
            })
        }
        // ---- MIPS32r2 ----
        Insn::Movz => step(env, in_slot, |b| sem::movz(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Movn => step(env, in_slot, |b| sem::movn(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Teq => step(env, in_slot, |b| sem::teq(b, rs, rt)).map(|()| none),
        Insn::Sync => step(env, in_slot, sem::sync).map(|()| none),
        Insn::Pref => step(env, in_slot, sem::pref).map(|()| none),
        Insn::Seb => step(env, in_slot, |b| sem::seb(b, rd, rt)).map(|()| wrote(rd)),
        Insn::Seh => step(env, in_slot, |b| sem::seh(b, rd, rt)).map(|()| wrote(rd)),
        Insn::Wsbh => step(env, in_slot, |b| sem::wsbh(b, rd, rt)).map(|()| wrote(rd)),
        Insn::Ext => step(env, in_slot, |b| {
            sem::ext(b, rt, rs, shamt, field_u(word, 11))
        })
        .map(|()| wrote(rt)),
        Insn::Ins => step(env, in_slot, |b| {
            sem::ins(b, rt, rs, shamt, field_u(word, 11))
        })
        .map(|()| wrote(rt)),
        Insn::Rdhwr => step(env, in_slot, |b| sem::rdhwr(b, rt, rd.0.into())).map(|()| wrote(rt)),
        Insn::Ll => load_gpr(env, rt, model, in_slot, |b| {
            sem::ll(b, rt, rs, imm, model.endian)
        }),
        Insn::Sc => {
            step(env, in_slot, |b| sem::sc(b, rt, rs, imm, model.endian)).map(|()| wrote(rt))
        }
        Insn::MulR2 => step(env, in_slot, |b| sem::mul(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Madd => step(env, in_slot, |b| sem::madd(b, rs, rt)).map(|()| none),
        Insn::Maddu => step(env, in_slot, |b| sem::maddu(b, rs, rt)).map(|()| none),
        Insn::Msub => step(env, in_slot, |b| sem::msub(b, rs, rt)).map(|()| none),
        Insn::Msubu => step(env, in_slot, |b| sem::msubu(b, rs, rt)).map(|()| none),
        Insn::ClzR2 => step(env, in_slot, |b| sem::clz(b, rd, rs)).map(|()| wrote(rd)),
        Insn::CloR2 => step(env, in_slot, |b| sem::clo(b, rd, rs)).map(|()| wrote(rd)),
        // ---- MIPS64 ----
        Insn::Daddu => step(env, in_slot, |b| sem::daddu(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Dsubu => step(env, in_slot, |b| sem::dsubu(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Dadd => step(env, in_slot, |b| sem::dadd(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Dsub => step(env, in_slot, |b| sem::dsub(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Daddiu => step(env, in_slot, |b| sem::daddiu(b, rt, rs, imm)).map(|()| wrote(rt)),
        Insn::Daddi => step(env, in_slot, |b| sem::daddi(b, rt, rs, imm)).map(|()| wrote(rt)),
        Insn::Dmult => step(env, in_slot, |b| sem::dmult(b, rs, rt)).map(|()| none),
        Insn::Dmultu => step(env, in_slot, |b| sem::dmultu(b, rs, rt)).map(|()| none),
        Insn::Ddiv => step(env, in_slot, |b| sem::ddiv(b, rs, rt)).map(|()| none),
        Insn::Ddivu => step(env, in_slot, |b| sem::ddivu(b, rs, rt)).map(|()| none),
        Insn::Dsll => step(env, in_slot, |b| sem::dsll(b, rd, rt, shamt)).map(|()| wrote(rd)),
        Insn::Dsrl => step(env, in_slot, |b| sem::dsrl(b, rd, rt, shamt)).map(|()| wrote(rd)),
        Insn::Dsra => step(env, in_slot, |b| sem::dsra(b, rd, rt, shamt)).map(|()| wrote(rd)),
        Insn::Dsll32 => step(env, in_slot, |b| sem::dsll32(b, rd, rt, shamt)).map(|()| wrote(rd)),
        Insn::Dsrl32 => step(env, in_slot, |b| sem::dsrl32(b, rd, rt, shamt)).map(|()| wrote(rd)),
        Insn::Dsra32 => step(env, in_slot, |b| sem::dsra32(b, rd, rt, shamt)).map(|()| wrote(rd)),
        Insn::Dsllv => step(env, in_slot, |b| sem::dsllv(b, rd, rt, rs)).map(|()| wrote(rd)),
        Insn::Dsrlv => step(env, in_slot, |b| sem::dsrlv(b, rd, rt, rs)).map(|()| wrote(rd)),
        Insn::Dsrav => step(env, in_slot, |b| sem::dsrav(b, rd, rt, rs)).map(|()| wrote(rd)),
        Insn::Ld => load_gpr(env, rt, model, in_slot, |b| {
            sem::ld(b, rt, rs, imm, model.endian)
        }),
        Insn::Lwu => load_gpr(env, rt, model, in_slot, |b| {
            sem::lwu(b, rt, rs, imm, model.endian)
        }),
        Insn::Lld => load_gpr(env, rt, model, in_slot, |b| {
            sem::lld(b, rt, rs, imm, model.endian)
        }),
        Insn::Sd => step(env, in_slot, |b| sem::sd(b, rt, rs, imm, model.endian)).map(|()| none),
        Insn::Scd => {
            step(env, in_slot, |b| sem::scd(b, rt, rs, imm, model.endian)).map(|()| wrote(rt))
        }
        Insn::Ldl => load_gpr(env, rt, model, in_slot, |b| {
            sem::ldl(b, rt, rs, imm, model.endian)
        }),
        Insn::Ldr => load_gpr(env, rt, model, in_slot, |b| {
            sem::ldr(b, rt, rs, imm, model.endian)
        }),
        Insn::Sdl => step(env, in_slot, |b| sem::sdl(b, rt, rs, imm, model.endian)).map(|()| none),
        Insn::Sdr => step(env, in_slot, |b| sem::sdr(b, rt, rs, imm, model.endian)).map(|()| none),
        Insn::Dext => step(env, in_slot, |b| {
            sem::dext(b, rt, rs, shamt, field_u(word, 11))
        })
        .map(|()| wrote(rt)),
        Insn::Dextm => step(env, in_slot, |b| {
            sem::dext(b, rt, rs, shamt, field_u(word, 11) + 32)
        })
        .map(|()| wrote(rt)),
        Insn::Dextu => step(env, in_slot, |b| {
            sem::dext(b, rt, rs, shamt + 32, field_u(word, 11))
        })
        .map(|()| wrote(rt)),
        Insn::Dins => step(env, in_slot, |b| {
            sem::dins(b, rt, rs, shamt, field_u(word, 11))
        })
        .map(|()| wrote(rt)),
        Insn::Dinsm => step(env, in_slot, |b| {
            sem::dins(b, rt, rs, shamt, field_u(word, 11) + 32)
        })
        .map(|()| wrote(rt)),
        Insn::Dinsu => step(env, in_slot, |b| {
            sem::dins(b, rt, rs, shamt + 32, field_u(word, 11))
        })
        .map(|()| wrote(rt)),
        Insn::DclzR2 | Insn::Dclz => {
            step(env, in_slot, |b| sem::dclz(b, rd, rs)).map(|()| wrote(rd))
        }
        Insn::DcloR2 | Insn::Dclo => {
            step(env, in_slot, |b| sem::dclo(b, rd, rs)).map(|()| wrote(rd))
        }
        Insn::Dsbh => step(env, in_slot, |b| sem::dsbh(b, rd, rt)).map(|()| wrote(rd)),
        Insn::Dshd => step(env, in_slot, |b| sem::dshd(b, rd, rt)).map(|()| wrote(rd)),
        // ---- Release 6 ----
        Insn::Seleqz => step(env, in_slot, |b| sem::seleqz(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Selnez => step(env, in_slot, |b| sem::selnez(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Mul | Insn::Mulu => {
            step(env, in_slot, |b| sem::mul(b, rd, rs, rt)).map(|()| wrote(rd))
        }
        Insn::Muh => step(env, in_slot, |b| sem::muh(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Muhu => step(env, in_slot, |b| sem::muhu(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::DivR6 => step(env, in_slot, |b| sem::div_r6(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Mod => step(env, in_slot, |b| sem::mod_(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::DivuR6 => step(env, in_slot, |b| sem::divu_r6(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Modu => step(env, in_slot, |b| sem::modu(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Dmul | Insn::Dmulu => {
            step(env, in_slot, |b| sem::dmul(b, rd, rs, rt)).map(|()| wrote(rd))
        }
        Insn::Dmuh => step(env, in_slot, |b| sem::dmuh(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Dmuhu => step(env, in_slot, |b| sem::dmuhu(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::DdivR6 => step(env, in_slot, |b| sem::ddiv_r6(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Dmod => step(env, in_slot, |b| sem::dmod(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::DdivuR6 => step(env, in_slot, |b| sem::ddivu_r6(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Dmodu => step(env, in_slot, |b| sem::dmodu(b, rd, rs, rt)).map(|()| wrote(rd)),
        Insn::Lsa => {
            step(env, in_slot, |b| sem::lsa(b, rd, rs, rt, (shamt & 3) + 1)).map(|()| wrote(rd))
        }
        Insn::Dlsa => {
            step(env, in_slot, |b| sem::dlsa(b, rd, rs, rt, (shamt & 3) + 1)).map(|()| wrote(rd))
        }
        Insn::Clz => step(env, in_slot, |b| sem::clz(b, rd, rs)).map(|()| wrote(rd)),
        Insn::Clo => step(env, in_slot, |b| sem::clo(b, rd, rs)).map(|()| wrote(rd)),
        Insn::Auipc => step(env, in_slot, |b| sem::auipc(b, rs, imm, pc)).map(|()| wrote(rs)),
        Insn::Aluipc => step(env, in_slot, |b| sem::aluipc(b, rs, imm, pc)).map(|()| wrote(rs)),
        Insn::Addiupc => {
            let imm19 = sext_bits(word, 19);
            step(env, in_slot, |b| sem::addiupc(b, rs, imm19, pc)).map(|()| wrote(rs))
        }
        Insn::Lwpc => {
            let imm19 = word & 0x7_ffff;
            load_gpr(env, rs, model, in_slot, |b| {
                sem::lwpc(b, rs, imm19, model.endian, pc)
            })
        }
        Insn::Lwupc => {
            let imm19 = word & 0x7_ffff;
            load_gpr(env, rs, model, in_slot, |b| {
                sem::lwupc(b, rs, imm19, model.endian, pc)
            })
        }
        Insn::Ldpc => {
            let imm18 = word & 0x3_ffff;
            load_gpr(env, rs, model, in_slot, |b| {
                sem::ldpc(b, rs, imm18, model.endian, pc)
            })
        }
        Insn::Bitswap => step(env, in_slot, |b| sem::bitswap(b, rd, rt)).map(|()| wrote(rd)),
        Insn::Dbitswap => step(env, in_slot, |b| sem::dbitswap(b, rd, rt)).map(|()| wrote(rd)),
        Insn::Align => {
            step(env, in_slot, |b| sem::align(b, rd, rs, rt, shamt & 3)).map(|()| wrote(rd))
        }
        Insn::Dalign => {
            step(env, in_slot, |b| sem::dalign(b, rd, rs, rt, shamt & 7)).map(|()| wrote(rd))
        }
        Insn::Bc => {
            let target = pc
                .wrapping_add(4)
                .wrapping_add(((sext_bits(word, 26) as i64) << 2) as u64);
            step(env, in_slot, |b| sem::bc(b, target)).map(|()| none)
        }
        Insn::Balc => {
            let target = pc
                .wrapping_add(4)
                .wrapping_add(((sext_bits(word, 26) as i64) << 2) as u64);
            step(env, in_slot, |b| sem::balc(b, pc, target)).map(|()| wrote(Gpr(31)))
        }
        Insn::Jic => step(env, in_slot, |b| sem::jic(b, rs, imm)).map(|()| none),
        Insn::Jialc => step(env, in_slot, |b| sem::jialc(b, rs, pc, imm)).map(|()| wrote(Gpr(31))),
        Insn::Beqzc => {
            let target = pc
                .wrapping_add(4)
                .wrapping_add(((sext_bits(word, 21) as i64) << 2) as u64);
            step(env, in_slot, |b| sem::beqzc(b, rs, pc, target)).map(|()| none)
        }
        Insn::Bnezc => {
            let target = pc
                .wrapping_add(4)
                .wrapping_add(((sext_bits(word, 21) as i64) << 2) as u64);
            step(env, in_slot, |b| sem::bnezc(b, rs, pc, target)).map(|()| none)
        }
        // ---- R6 のコンパクト分岐（imm16 << 2 の pc 相対）----
        Insn::Bovc
        | Insn::Bnvc
        | Insn::Beqc
        | Insn::Bnec
        | Insn::Bgeuc
        | Insn::Bltuc
        | Insn::Bgec
        | Insn::Bltc
        | Insn::Blezalc
        | Insn::Bnezalc
        | Insn::Bgezalc
        | Insn::Bltzalc
        | Insn::Bgtzalc
        | Insn::Blezc
        | Insn::Bgtzc
        | Insn::Bgezc
        | Insn::Bltzc => {
            let target = pc.wrapping_add(4).wrapping_add(((imm as i64) << 2) as u64);
            let link = matches!(
                insn,
                Insn::Blezalc | Insn::Bnezalc | Insn::Bgezalc | Insn::Bltzalc | Insn::Bgtzalc
            );
            step(env, in_slot, |b| match insn {
                Insn::Bovc => sem::bovc(b, rs, rt, pc, target),
                Insn::Bnvc => sem::bnvc(b, rs, rt, pc, target),
                Insn::Beqc => sem::beqc(b, rs, rt, pc, target),
                Insn::Bnec => sem::bnec(b, rs, rt, pc, target),
                Insn::Bgeuc => sem::bgeuc(b, rs, rt, pc, target),
                Insn::Bltuc => sem::bltuc(b, rs, rt, pc, target),
                Insn::Bgec => sem::bgec(b, rs, rt, pc, target),
                Insn::Bltc => sem::bltc(b, rs, rt, pc, target),
                Insn::Blezalc => sem::blezalc(b, rt, pc, target),
                Insn::Bnezalc => sem::bnezalc(b, rt, pc, target),
                Insn::Bgezalc => sem::bgezalc(b, rt, pc, target),
                Insn::Bltzalc => sem::bltzalc(b, rt, pc, target),
                Insn::Bgtzalc => sem::bgtzalc(b, rt, pc, target),
                Insn::Blezc => sem::blezc(b, rt, pc, target),
                Insn::Bgtzc => sem::bgtzc(b, rt, pc, target),
                Insn::Bgezc => sem::bgezc(b, rt, pc, target),
                Insn::Bltzc => sem::bltzc(b, rt, pc, target),
                _ => unreachable!("compact branch arm"),
            })
            .map(|()| Effect {
                wrote: if link { Some(31) } else { None },
                delayed: None,
            })
        }
        // ---- R6 の SPECIAL3 LL/SC と REGIMM 系、上位即値 ----
        Insn::LlR6 => {
            let off = sext_bits(word >> 7, 9);
            load_gpr(env, rt, model, in_slot, |b| {
                sem::ll(b, rt, rs, off, model.endian)
            })
        }
        Insn::ScR6 => {
            let off = sext_bits(word >> 7, 9);
            step(env, in_slot, |b| sem::sc(b, rt, rs, off, model.endian)).map(|()| wrote(rt))
        }
        Insn::LldR6 => {
            let off = sext_bits(word >> 7, 9);
            load_gpr(env, rt, model, in_slot, |b| {
                sem::lld(b, rt, rs, off, model.endian)
            })
        }
        Insn::ScdR6 => {
            let off = sext_bits(word >> 7, 9);
            step(env, in_slot, |b| sem::scd(b, rt, rs, off, model.endian)).map(|()| wrote(rt))
        }
        Insn::Lle => {
            let off = sext_bits(word >> 7, 9);
            load_gpr(env, rt, model, in_slot, |b| {
                sem::lle(b, rt, rs, off, model.endian)
            })
        }
        Insn::Sce => {
            let off = sext_bits(word >> 7, 9);
            step(env, in_slot, |b| sem::sce(b, rt, rs, off, model.endian)).map(|()| wrote(rt))
        }
        // llwp/llwpe は R6 専用（ロード遅延を持つモデルでは復号しない）。
        // rt と rd の両方に書くが、遅延追跡が要るのは rt 側だけで足りる。
        Insn::Llwp | Insn::Llwpe => load_gpr(env, rt, model, in_slot, |b| {
            sem::llwp(b, rt, rd, rs, model.endian)
        }),
        Insn::Scwp | Insn::Scwpe => {
            step(env, in_slot, |b| sem::scwp(b, rt, rd, rs, model.endian)).map(|()| wrote(rt))
        }
        Insn::Lwc1 => step(env, in_slot, |b| {
            sem::lwc1(b, rt.0, rs, imm, model.endian, false)
        })
        .map(|()| none),
        Insn::Swc1 => step(env, in_slot, |b| {
            sem::swc1(b, rt.0, rs, imm, model.endian, false)
        })
        .map(|()| none),
        Insn::Ldc1 => step(env, in_slot, |b| {
            sem::lwc1(b, rt.0, rs, imm, model.endian, true)
        })
        .map(|()| none),
        Insn::Sdc1 => step(env, in_slot, |b| {
            sem::swc1(b, rt.0, rs, imm, model.endian, true)
        })
        .map(|()| none),
        Insn::Lwxc1 => step(env, in_slot, |b| {
            sem::lwxc1(b, rd.0, rs, rt, model.endian, false, false)
        })
        .map(|()| none),
        Insn::Ldxc1 => step(env, in_slot, |b| {
            sem::lwxc1(b, rd.0, rs, rt, model.endian, true, false)
        })
        .map(|()| none),
        Insn::Swxc1 => step(env, in_slot, |b| {
            sem::lwxc1(b, rd.0, rs, rt, model.endian, false, true)
        })
        .map(|()| none),
        Insn::Sdxc1 => step(env, in_slot, |b| {
            sem::lwxc1(b, rd.0, rs, rt, model.endian, true, true)
        })
        .map(|()| none),
        Insn::Mfc1 => step(env, in_slot, |b| sem::mfc1(b, rt, rd.0, false)).map(|()| wrote(rt)),
        Insn::Dmfc1 => step(env, in_slot, |b| sem::mfc1(b, rt, rd.0, true)).map(|()| wrote(rt)),
        Insn::Mtc1 => step(env, in_slot, |b| sem::mtc1(b, rt, rd.0, false)).map(|()| none),
        Insn::Dmtc1 => step(env, in_slot, |b| sem::mtc1(b, rt, rd.0, true)).map(|()| none),
        Insn::Mfhc1 => step(env, in_slot, |b| sem::mfhc1(b, rt, rd.0, false)).map(|()| wrote(rt)),
        Insn::Mthc1 => step(env, in_slot, |b| sem::mfhc1(b, rt, rd.0, true)).map(|()| none),
        Insn::Cfc1 => step(env, in_slot, |b| sem::cfc1(b, rt, rd.0)).map(|()| wrote(rt)),
        Insn::Ctc1 => step(env, in_slot, |b| sem::ctc1(b, rt, rd.0)).map(|()| none),
        Insn::Bc1f | Insn::Bc1t | Insn::Bc1fl | Insn::Bc1tl => {
            let cc = ((word >> 18) & 7) as u8;
            let tf = (word >> 16) & 1 != 0;
            let nd = (word >> 17) & 1 != 0;
            step(env, in_slot, |b| sem::bc1_delay(b, pc, imm, cc, tf, nd)).map(|()| none)
        }
        Insn::AddS => step(env, in_slot, |b| sem::fp3(b, fd, fs, ft, 0, false)).map(|()| none),
        Insn::SubS => step(env, in_slot, |b| sem::fp3(b, fd, fs, ft, 1, false)).map(|()| none),
        Insn::MulS => step(env, in_slot, |b| sem::fp3(b, fd, fs, ft, 2, false)).map(|()| none),
        Insn::DivS => step(env, in_slot, |b| sem::fp3(b, fd, fs, ft, 3, false)).map(|()| none),
        Insn::AddD => step(env, in_slot, |b| sem::fp3(b, fd, fs, ft, 0, true)).map(|()| none),
        Insn::SubD => step(env, in_slot, |b| sem::fp3(b, fd, fs, ft, 1, true)).map(|()| none),
        Insn::MulD => step(env, in_slot, |b| sem::fp3(b, fd, fs, ft, 2, true)).map(|()| none),
        Insn::DivD => step(env, in_slot, |b| sem::fp3(b, fd, fs, ft, 3, true)).map(|()| none),
        Insn::SqrtS => step(env, in_slot, |b| sem::fp1(b, fd, fs, 4, false)).map(|()| none),
        Insn::SqrtD => step(env, in_slot, |b| sem::fp1(b, fd, fs, 4, true)).map(|()| none),
        Insn::AbsS => step(env, in_slot, |b| sem::fp1(b, fd, fs, 5, false)).map(|()| none),
        Insn::AbsD => step(env, in_slot, |b| sem::fp1(b, fd, fs, 5, true)).map(|()| none),
        Insn::MovS => step(env, in_slot, |b| sem::fp1(b, fd, fs, 6, false)).map(|()| none),
        Insn::MovD => step(env, in_slot, |b| sem::fp1(b, fd, fs, 6, true)).map(|()| none),
        Insn::NegS => step(env, in_slot, |b| sem::fp1(b, fd, fs, 7, false)).map(|()| none),
        Insn::NegD => step(env, in_slot, |b| sem::fp1(b, fd, fs, 7, true)).map(|()| none),
        Insn::RecipS => step(env, in_slot, |b| sem::fp1(b, fd, fs, 0x15, false)).map(|()| none),
        Insn::RecipD => step(env, in_slot, |b| sem::fp1(b, fd, fs, 0x15, true)).map(|()| none),
        Insn::RsqrtS => step(env, in_slot, |b| sem::fp1(b, fd, fs, 0x16, false)).map(|()| none),
        Insn::RsqrtD => step(env, in_slot, |b| sem::fp1(b, fd, fs, 0x16, true)).map(|()| none),
        Insn::RoundWS => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 0, false, false)).map(|()| none)
        }
        Insn::TruncWS => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 1, false, false)).map(|()| none)
        }
        Insn::CeilWS => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 2, false, false)).map(|()| none)
        }
        Insn::FloorWS => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 3, false, false)).map(|()| none)
        }
        Insn::RoundWD => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 0, true, false)).map(|()| none)
        }
        Insn::TruncWD => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 1, true, false)).map(|()| none)
        }
        Insn::CeilWD => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 2, true, false)).map(|()| none)
        }
        Insn::FloorWD => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 3, true, false)).map(|()| none)
        }
        Insn::RoundLS => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 0, false, true)).map(|()| none)
        }
        Insn::TruncLS => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 1, false, true)).map(|()| none)
        }
        Insn::CeilLS => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 2, false, true)).map(|()| none)
        }
        Insn::FloorLS => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 3, false, true)).map(|()| none)
        }
        Insn::RoundLD => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 0, true, true)).map(|()| none)
        }
        Insn::TruncLD => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 1, true, true)).map(|()| none)
        }
        Insn::CeilLD => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 2, true, true)).map(|()| none)
        }
        Insn::FloorLD => {
            step(env, in_slot, |b| sem::fp_round(b, fd, fs, 3, true, true)).map(|()| none)
        }
        Insn::MovcfS | Insn::MovcfD => {
            let cc = ((word >> 18) & 7) as u8;
            let tf = (word >> 16) & 1 != 0;
            let dbl = insn == Insn::MovcfD;
            step(env, in_slot, |b| {
                sem::fp_movc(b, fd, fs, cc, tf, rt, dbl, true)
            })
            .map(|()| none)
        }
        Insn::MovzS | Insn::MovnS | Insn::MovzD | Insn::MovnD => {
            let tf = matches!(insn, Insn::MovnS | Insn::MovnD);
            let dbl = matches!(insn, Insn::MovzD | Insn::MovnD);
            step(env, in_slot, |b| {
                sem::fp_movc(b, fd, fs, 0, tf, rt, dbl, false)
            })
            .map(|()| none)
        }
        Insn::CcondS => step(env, in_slot, |b| {
            sem::fp_cond(
                b,
                fs,
                ft,
                (word & 0xf) as u8,
                ((word >> 8) & 7) as u8,
                false,
            )
        })
        .map(|()| none),
        Insn::CcondD => step(env, in_slot, |b| {
            sem::fp_cond(b, fs, ft, (word & 0xf) as u8, ((word >> 8) & 7) as u8, true)
        })
        .map(|()| none),
        Insn::CvtSD
        | Insn::CvtSW
        | Insn::CvtSL
        | Insn::CvtDS
        | Insn::CvtDW
        | Insn::CvtDL
        | Insn::CvtWS
        | Insn::CvtWD
        | Insn::CvtWL
        | Insn::CvtLS
        | Insn::CvtLD
        | Insn::CvtLW => {
            let (src, dst) = match insn {
                Insn::CvtSD => (1, 0),
                Insn::CvtSW => (2, 0),
                Insn::CvtSL => (3, 0),
                Insn::CvtDS => (0, 1),
                Insn::CvtDW => (2, 1),
                Insn::CvtDL => (3, 1),
                Insn::CvtWS => (0, 2),
                Insn::CvtWD => (1, 2),
                Insn::CvtWL => (3, 2),
                Insn::CvtLS => (0, 3),
                Insn::CvtLD => (1, 3),
                Insn::CvtLW => (2, 3),
                _ => (0, 0),
            };
            let rm = (get_u64(env, sem::fcsr_ref().offset()) & 3) as u8;
            step(env, in_slot, |b| sem::fp_cvt(b, fd, fs, dst, src, rm)).map(|()| none)
        }
        Insn::MaddS
        | Insn::MaddD
        | Insn::MsubS
        | Insn::MsubD
        | Insn::NmaddS
        | Insn::NmaddD
        | Insn::NmsubS
        | Insn::NmsubD => {
            let dbl = matches!(
                insn,
                Insn::MaddD | Insn::MsubD | Insn::NmaddD | Insn::NmsubD
            );
            let sub = matches!(
                insn,
                Insn::MsubS | Insn::MsubD | Insn::NmsubS | Insn::NmsubD
            );
            let neg = matches!(
                insn,
                Insn::NmaddS | Insn::NmaddD | Insn::NmsubS | Insn::NmsubD
            );
            let fr = ((word >> 11) & 31) as u8;
            let fdst = ((word >> 6) & 31) as u8;
            step(env, in_slot, |b| {
                sem::fp_madd(b, fdst, fr, rs.0, rt.0, dbl, sub, neg)
            })
            .map(|()| none)
        }
        Insn::Nal => step(env, in_slot, |b| sem::nal(b, pc)).map(|()| wrote(Gpr(31))),
        Insn::Bal => step(env, in_slot, |b| sem::bal_delay(b, pc, imm)).map(|()| wrote(Gpr(31))),
        Insn::Dahi => step(env, in_slot, |b| sem::dahi(b, rs, imm)).map(|()| wrote(rs)),
        Insn::Dati => step(env, in_slot, |b| sem::dati(b, rs, imm)).map(|()| wrote(rs)),
        Insn::Aui => step(env, in_slot, |b| sem::aui(b, rt, rs, imm)).map(|()| wrote(rt)),
        Insn::Daui => step(env, in_slot, |b| sem::daui(b, rt, rs, imm)).map(|()| wrote(rt)),
        Insn::Synci => step(env, in_slot, |b| sem::synci(b, rs, imm)).map(|()| none),
    }
}

fn field_u(word: u32, shift: u32) -> u32 {
    (word >> shift) & 31
}

fn sext_bits(word: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    ((word << shift) as i32) >> shift
}

fn load_word(
    env: &mut BareEnv,
    rt: Gpr,
    rs: Gpr,
    imm: i32,
    model: MipsModel,
    in_slot: bool,
) -> Result<Effect, Stop> {
    load_gpr(env, rt, model, in_slot, |b| {
        sem::lw_endian(b, rt, rs, imm, model.endian)
    })
}

fn load_gpr<F>(
    env: &mut BareEnv,
    rt: Gpr,
    model: MipsModel,
    in_slot: bool,
    f: F,
) -> Result<Effect, Stop>
where
    F: FnOnce(&mut polyisa_engine::interp::InterpBackend) -> Result<(), InterpExit>,
{
    let old = reg(env, rt.0);
    step(env, in_slot, f)?;
    if model.load_delay && rt.0 != 0 {
        let new = reg(env, rt.0);
        set_reg(env, rt.0, old);
        Ok(Effect {
            wrote: Some(rt.0),
            delayed: Some(new),
        })
    } else {
        Ok(wrote(rt))
    }
}

fn wrote(rd: Gpr) -> Effect {
    Effect {
        wrote: if rd.0 == 0 { None } else { Some(rd.0) },
        delayed: None,
    }
}

pub(super) fn commit(env: &mut BareEnv) -> Result<(), Stop> {
    step(env, false, sem::commit)
}

pub(super) fn step<F>(env: &mut BareEnv, in_slot: bool, f: F) -> Result<(), Stop>
where
    F: FnOnce(&mut polyisa_engine::interp::InterpBackend) -> Result<(), InterpExit>,
{
    match env.step(f) {
        Ok(()) => Ok(()),
        Err(InterpExit::Exception(mut exception)) => {
            exception.in_delay_slot = in_slot;
            if std::env::var_os("POLYISA_MIPS_TRACE").is_some() {
                let pc = get_u64(env, sem::pc_ref().offset());
                eprintln!(
                    "exc {:?} addr={:?} slot={in_slot} pc={pc:#x}",
                    exception.kind, exception.addr
                );
                for r in 0u8..32 {
                    let v = get_u64(env, Gpr(r).state().offset());
                    eprintln!("  r{r}={v:#x}");
                }
                if let Some(a) = exception.addr {
                    let base = a & !0xfff;
                    for d in -4i64..4 {
                        let p = base.wrapping_add_signed(d * 0x1000);
                        eprintln!(
                            "  map {p:#x}: {}",
                            env.backend.mem.is_mapped(polyisa_mem::PageNo(p >> 12))
                        );
                    }
                }
            }
            Err(Stop::Exception(exception))
        }
        Err(InterpExit::Unimplemented(_)) => Err(Stop::Unimplemented {
            pc: get_u64(env, sem::pc_ref().offset()),
            word: 0,
        }),
    }
}

pub(super) fn fetch(env: &BareEnv, pc: u64, endian: Endian, in_slot: bool) -> Result<u32, Stop> {
    if !pc.is_multiple_of(4) {
        return Err(Stop::Exception(GuestException {
            kind: ExceptionKind::Align,
            code: 0,
            addr: Some(pc),
            in_delay_slot: in_slot,
        }));
    }
    let mut buf = [0u8; 4];
    let acc = Access {
        endian,
        align: Align::Natural,
        kind: AccessKind::Fetch,
    };
    if env.backend.mem.read(VirtAddr(pc), &mut buf, acc).is_err() {
        return Err(Stop::Unimplemented {
            pc,
            word: 0xffff_ffff,
        });
    }
    Ok(match endian {
        Endian::Be => u32::from_be_bytes(buf),
        Endian::Le => u32::from_le_bytes(buf),
    })
}

pub(super) fn release_pending(
    env: &mut BareEnv,
    pending: Option<(u8, u64)>,
    keep: &[u8],
) -> Option<(u8, u64)> {
    if let Some((reg, value)) = pending
        && !keep.contains(&reg)
    {
        set_reg(env, reg, value);
    }
    None
}

fn j_target(pc: u64, word: u32, is64: bool) -> u64 {
    // J 型の飛び先は遅延スロットの PC 上位と instr_index<<2 の合成。
    // 32 ビットは (PC+4)[31:28]、64 ビットは (PC+4)[63:28] を使う。
    let region = if is64 {
        pc.wrapping_add(4) & !0x0fff_ffff
    } else {
        pc.wrapping_add(4) & 0xf000_0000
    };
    region | (u64::from(word & 0x03ff_ffff) << 2)
}

fn field_reg(word: u32, shift: u32) -> Gpr {
    Gpr(((word >> shift) & 31) as u8)
}

pub(super) fn reg(env: &mut BareEnv, index: u8) -> u64 {
    if index == 0 {
        0
    } else {
        env.backend.get(Gpr(index).state())
    }
}

pub(super) fn set_reg(env: &mut BareEnv, index: u8, value: u64) {
    if index != 0 {
        env.backend.set(Gpr(index).state(), value);
    }
}

pub(super) fn get_u64(env: &mut BareEnv, offset: usize) -> u64 {
    env.backend
        .get(polyisa_sem::StateRef::<polyisa_sem::W64>::from_offset(
            offset,
        ))
}

pub(super) fn set_u64(env: &mut BareEnv, offset: usize, value: u64) {
    env.backend.set(
        polyisa_sem::StateRef::<polyisa_sem::W64>::from_offset(offset),
        value,
    )
}
