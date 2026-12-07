// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V の 16 ビット圧縮命令（C/Zca/Zcb/Zcd/Zcf）の実行と即値展開である。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::Ctrl;
use polyisa_guest_riscv::sem::{self, Fpr, Gpr};
use polyisa_guest_riscv::{Insn, decode_model_ex};

use super::Outcome;

/// 16ビット命令を1件実行する。継続するとき None、退出するとき Some を返す。
/// RV32/RV64 で符号化が重なる命令は、モデル対応デコード（`decode_model`、
/// ADR-0006）が `when` の述語で振り分ける。
/// Ref: SPEC-RISCV-UNPRIV (20250508) §C.
pub(super) fn step_c(env: &mut BareEnv, w16: u16, rv32: bool, feats: u128) -> Option<Outcome> {
    let word = u32::from(w16);
    let Some(insn) = decode_model_ex(u128::from(word), 16, !rv32, feats) else {
        return Some(Outcome::Unimplemented {
            pc: env.pc,
            word: u128::from(word),
        });
    };
    let r = run_c(env, insn, word, rv32);
    match r {
        Ok(()) => {
            if env.backend.ctrl == Ctrl::Fallthrough {
                env.pc += 2;
            }
            None
        }
        Err(o) => Some(o),
    }
}

/// 圧縮レジスタ番号（3ビット）。x8〜x15 を指す。
fn c_reg3(w: u16, lo: u32) -> u8 {
    (((w as u32) >> lo) & 7) as u8 + 8
}

/// 5ビットレジスタ番号。
fn creg5(w: u16) -> u8 {
    (((w as u32) >> 7) & 31) as u8
}

/// CR 形式の rs1/rd（[11:7]）。
fn crd5(w: u16) -> u8 {
    (((w as u32) >> 7) & 31) as u8
}

/// CR 形式の rs2（[6:2]）。
fn crs2(w: u16) -> u8 {
    (((w as u32) >> 2) & 31) as u8
}

fn crd3(w: u16) -> u8 {
    c_reg3(w, 2)
}

fn crs1(w: u16) -> u8 {
    c_reg3(w, 7)
}

/// C.ADDI4SPN の nzuimm[9:2]。Ref: SPEC-RISCV-UNPRIV（C 拡張の即値表）。
fn c_addi4spn_uimm(w: u16) -> u32 {
    let w = w as u32;
    (((w >> 7) & 0xF) << 6) | (((w >> 11) & 3) << 4) | (((w >> 5) & 1) << 3) | (((w >> 6) & 1) << 2)
}

/// CL 形式のロード・ストア即値（c.lw/c.sw/c.flw/c.fsw 用）。
fn c_lw_uimm(w: u16) -> u32 {
    let w = w as u32;
    (((w >> 12) & 1) << 5)
        | (((w >> 11) & 1) << 4)
        | (((w >> 10) & 1) << 3)
        | (((w >> 6) & 1) << 2)
        | (((w >> 5) & 1) << 6)
}

/// Zcb の byte アクセス即値（0 または 1）。
fn c_zcb_b_uimm(w: u16) -> u32 {
    (((w as u32) >> 6) & 1) | ((((w as u32) >> 5) & 1) << 1)
}

/// Zcb の half アクセス即値（0 または 2）。
fn c_zcb_h_uimm(w: u16) -> u32 {
    (((w as u32) >> 5) & 1) << 1
}

/// C.ADDI16SP の nzimm[9:4]（符号付き10ビット相当に復元する）。
fn c_addi16sp_imm(w: u16) -> i64 {
    let w = w as u32;
    let nz = (((w >> 12) & 1) << 9)
        | (((w >> 3) & 3) << 7)
        | (((w >> 5) & 1) << 6)
        | (((w >> 2) & 1) << 5)
        | (((w >> 6) & 1) << 4);
    if nz & 0x200 != 0 {
        nz as i64 - 1024
    } else {
        nz as i64
    }
}

/// C.LUI の nzimm[17:12]。6ビット符号付きで、sem側で12ビット左へ寄せる。
/// Ref: SPEC-RISCV-UNPRIV（C 拡張の即値表）。
fn c_lui_imm(w: u16) -> i64 {
    let w = w as u32;
    let v = (((w >> 12) & 1) << 5) | ((w >> 2) & 0x1F);
    if v & 0x20 != 0 {
        v as i64 - 64
    } else {
        v as i64
    }
}

/// CI/CB 形式の 6 ビット即値・シフト量（符号付きに復元する）。
fn c_imm6(w: u16) -> i64 {
    let v = ((((w as u32) >> 12) & 1) << 5) | (((w as u32) >> 2) & 0x1F);
    if v & 0x20 != 0 {
        v as i64 - 64
    } else {
        v as i64
    }
}

/// CI 形式のシフト量（0 拡張）。
fn c_shamt6(w: u16) -> u64 {
    ((((w as u32) >> 12) & 1) << 5 | (((w as u32) >> 2) & 0x1F)) as u64
}

/// CJ 形式のジャンプオフセット（符号付き）。
fn c_j_imm(w: u16) -> i64 {
    let w = w as u32;
    let v = (((w >> 12) & 1) << 11)
        | (((w >> 11) & 1) << 4)
        | (((w >> 9) & 3) << 8)
        | (((w >> 8) & 1) << 10)
        | (((w >> 7) & 1) << 6)
        | (((w >> 6) & 1) << 7)
        | (((w >> 3) & 7) << 1)
        | (((w >> 2) & 1) << 5);
    if v & 0x800 != 0 {
        v as i64 - 4096
    } else {
        v as i64
    }
}

/// CB 形式の分岐オフセット（符号付き）。
/// inst[12]=off[8]、inst[11:10]=off[4:3]、inst[6:2]=off[7:6|2:1|5]。
/// Ref: SPEC-RISCV-UNPRIV（C 拡張の即値表）。
fn c_b_imm(w: u16) -> i64 {
    let w = w as u32;
    let v = (((w >> 12) & 1) << 8)
        | (((w >> 11) & 1) << 4)
        | (((w >> 10) & 1) << 3)
        | (((w >> 6) & 1) << 7)
        | (((w >> 5) & 1) << 6)
        | (((w >> 4) & 1) << 2)
        | (((w >> 3) & 1) << 1)
        | (((w >> 2) & 1) << 5);
    if v & 0x100 != 0 {
        v as i64 - 512
    } else {
        v as i64
    }
}

/// C.LWSP の uimm[7:2]。
fn c_lwsp_uimm(w: u16) -> u32 {
    let w = w as u32;
    (((w >> 12) & 1) << 5)
        | (((w >> 6) & 1) << 4)
        | (((w >> 5) & 1) << 3)
        | (((w >> 4) & 1) << 2)
        | (((w >> 2) & 3) << 6)
}

/// C.SWSP の uimm[7:2]。
fn c_swsp_uimm(w: u16) -> u32 {
    let w = w as u32;
    (((w >> 9) & 0xF) << 2) | (((w >> 7) & 3) << 6)
}

/// CL 形式の倍精度ロード・ストア即値（c.ld/c.sd 用）の uimm[7:3]。
/// inst[12:10]=off[5:3]、inst[6:5]=off[7:6]。
/// Ref: SPEC-RISCV-UNPRIV（C 拡張の即値表）。
fn c_ld_uimm(w: u16) -> u32 {
    let w = w as u32;
    (((w >> 10) & 7) << 3) | (((w >> 5) & 3) << 6)
}

/// C.LDSP の uimm[8:3]。
/// inst[12]=off[5]、inst[6:5]=off[4:3]、inst[4:2]=off[8:6]。
/// inst[7] は rd の一部でありオフセットに含めない。
/// Ref: SPEC-RISCV-UNPRIV（C 拡張の即値表）。
fn c_ldsp_uimm(w: u16) -> u32 {
    let w = w as u32;
    (((w >> 5) & 1) << 3)
        | (((w >> 6) & 1) << 4)
        | (((w >> 12) & 1) << 5)
        | (((w >> 2) & 1) << 6)
        | (((w >> 3) & 1) << 7)
        | (((w >> 4) & 1) << 8)
}

/// C.SDSP の uimm[8:3]。
/// inst[12:10]=off[5:3]、inst[9:7]=off[8:6]。
/// Ref: SPEC-RISCV-UNPRIV（C 拡張の即値表）。
fn c_sdsp_uimm(w: u16) -> u32 {
    let w = w as u32;
    (((w >> 10) & 1) << 3)
        | (((w >> 11) & 1) << 4)
        | (((w >> 12) & 1) << 5)
        | (((w >> 7) & 1) << 6)
        | (((w >> 8) & 1) << 7)
        | (((w >> 9) & 1) << 8)
}

/// 16ビット命令を実行する。Ok は実行して継続、Err は退出する。
fn run_c(env: &mut BareEnv, insn: Insn, word: u32, rv32: bool) -> Result<(), Outcome> {
    let w = word as u16;
    let r = |b: u32, lo: u32| ((word >> lo) & ((1u32 << b) - 1)) as u8;
    let ok = match insn {
        Insn::CAddi4spn => {
            let rd = Gpr(crd3(w));
            let uimm = c_addi4spn_uimm(w) as i64;
            env.step(|b| sem::c_addi4spn(b, rd, uimm))
        }
        Insn::CLw => {
            let rd = Gpr(crd3(w));
            let rs1 = Gpr(crs1(w));
            let off = c_lw_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_lw_rv32(b, rd, rs1, off))
            } else {
                env.step(|b| sem::c_lw(b, rd, rs1, off))
            }
        }
        Insn::CMop1 => env.step(sem::c_mop),
        Insn::CMop3 => env.step(sem::c_mop),
        Insn::CMop5 => env.step(sem::c_mop),
        Insn::CMop7 => env.step(sem::c_mop),
        Insn::CMop9 => env.step(sem::c_mop),
        Insn::CMop11 => env.step(sem::c_mop),
        Insn::CMop13 => env.step(sem::c_mop),
        Insn::CMop15 => env.step(sem::c_mop),
        Insn::CLbu => {
            let rd = Gpr(crd3(w));
            let rs1 = Gpr(crs1(w));
            let off = c_zcb_b_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_lbu_rv32(b, rd, rs1, off))
            } else {
                env.step(|b| sem::c_lbu(b, rd, rs1, off))
            }
        }
        Insn::CLh => {
            let rd = Gpr(crd3(w));
            let rs1 = Gpr(crs1(w));
            let off = c_zcb_h_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_lh_rv32(b, rd, rs1, off))
            } else {
                env.step(|b| sem::c_lh(b, rd, rs1, off))
            }
        }
        Insn::CLhu => {
            let rd = Gpr(crd3(w));
            let rs1 = Gpr(crs1(w));
            let off = c_zcb_h_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_lhu_rv32(b, rd, rs1, off))
            } else {
                env.step(|b| sem::c_lhu(b, rd, rs1, off))
            }
        }
        Insn::CSb => {
            let rs1 = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            let off = c_zcb_b_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_sb_rv32(b, rs1, rs2, off))
            } else {
                env.step(|b| sem::c_sb(b, rs1, rs2, off))
            }
        }
        Insn::CSh => {
            let rs1 = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            let off = c_zcb_h_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_sh_rv32(b, rs1, rs2, off))
            } else {
                env.step(|b| sem::c_sh(b, rs1, rs2, off))
            }
        }
        Insn::CFlw => {
            let rd = Fpr(crd3(w));
            let rs1 = Gpr(crs1(w));
            let off = c_lw_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_flw_rv32(b, rd, rs1, off))
            } else {
                env.step(|b| sem::c_flw(b, rd, rs1, off))
            }
        }
        Insn::CSw => {
            let rs1 = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            let off = c_lw_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_sw_rv32(b, rs1, rs2, off))
            } else {
                env.step(|b| sem::c_sw(b, rs1, rs2, off))
            }
        }
        Insn::CFsw => {
            let rs1 = Gpr(crs1(w));
            let rs2 = Fpr(crd3(w));
            let off = c_lw_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_fsw_rv32(b, rs1, rs2, off))
            } else {
                env.step(|b| sem::c_fsw(b, rs1, rs2, off))
            }
        }
        Insn::CFld => {
            let rd = Fpr(crd3(w));
            let rs1 = Gpr(crs1(w));
            let off = c_ld_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_fld_rv32(b, rd, rs1, off))
            } else {
                env.step(|b| sem::c_fld(b, rd, rs1, off))
            }
        }
        Insn::CFsd => {
            let rs1 = Gpr(crs1(w));
            let rs2 = Fpr(crd3(w));
            let off = c_ld_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_fsd_rv32(b, rs1, rs2, off))
            } else {
                env.step(|b| sem::c_fsd(b, rs1, rs2, off))
            }
        }
        Insn::CFlwsp => {
            let rd = Fpr(creg5(w));
            let off = c_lwsp_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_flwsp_rv32(b, rd, off))
            } else {
                env.step(|b| sem::c_flwsp(b, rd, off))
            }
        }
        Insn::CFswsp => {
            // CSS 形式。rs2 は bits[6:2]（CI の rd とは位置が違う）。
            let rs2 = Fpr(crs2(w));
            let off = c_swsp_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_fswsp_rv32(b, rs2, off))
            } else {
                env.step(|b| sem::c_fswsp(b, rs2, off))
            }
        }
        Insn::CFldsp => {
            let rd = Fpr(creg5(w));
            let off = c_ldsp_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_fldsp_rv32(b, rd, off))
            } else {
                env.step(|b| sem::c_fldsp(b, rd, off))
            }
        }
        Insn::CFsdsp => {
            // CSS 形式。rs2 は bits[6:2]。
            let rs2 = Fpr(crs2(w));
            let off = c_sdsp_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_fsdsp_rv32(b, rs2, off))
            } else {
                env.step(|b| sem::c_fsdsp(b, rs2, off))
            }
        }
        Insn::CLd => {
            if rv32 {
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
            let rd = Gpr(crd3(w));
            let rs1 = Gpr(crs1(w));
            let off = c_ld_uimm(w) as i64;
            env.step(|b| sem::c_ld(b, rd, rs1, off))
        }
        Insn::CSd => {
            if rv32 {
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
            let rs1 = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            let off = c_ld_uimm(w) as i64;
            env.step(|b| sem::c_sd(b, rs1, rs2, off))
        }
        Insn::CAddi => {
            let rd = Gpr(r(5, 7));
            let imm = c_imm6(w);
            if rv32 {
                env.step(|b| sem::c_addi_rv32(b, rd, imm))
            } else {
                env.step(|b| sem::c_addi(b, rd, imm))
            }
        }
        Insn::CAddiw => {
            if rv32 {
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
            let rd = Gpr(r(5, 7));
            let imm = c_imm6(w);
            env.step(|b| sem::c_addiw(b, rd, imm))
        }
        Insn::CJal => {
            // RV32 のみ（RV64 では CAddiw に分配される）。
            if !rv32 {
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
            let pc = env.pc;
            let off = c_j_imm(w);
            env.step(|b| sem::c_jal(b, pc, off))
        }
        Insn::CLi => {
            let rd = Gpr(r(5, 7));
            let imm = c_imm6(w);
            if rv32 {
                env.step(|b| sem::c_li_rv32(b, rd, imm))
            } else {
                env.step(|b| sem::c_li(b, rd, imm))
            }
        }
        Insn::CLuiAddi16sp => {
            let rd = Gpr(r(5, 7));
            if rd.0 == 2 {
                let imm = c_addi16sp_imm(w);
                if rv32 {
                    env.step(|b| sem::c_lui_addi16sp_rv32(b, rd, imm))
                } else {
                    env.step(|b| sem::c_lui_addi16sp(b, rd, imm))
                }
            } else {
                let imm = c_lui_imm(w);
                if rv32 {
                    env.step(|b| sem::c_lui_rv32(b, rd, imm))
                } else {
                    env.step(|b| sem::c_lui_addi16sp(b, rd, imm))
                }
            }
        }
        Insn::CJ => {
            let pc = env.pc;
            let off = c_j_imm(w);
            if rv32 {
                env.step(|b| sem::c_j_rv32(b, pc, off))
            } else {
                env.step(|b| sem::c_j(b, pc, off))
            }
        }
        Insn::CBeqz => {
            let rs1 = Gpr(crs1(w));
            let pc = env.pc;
            let off = c_b_imm(w);
            if rv32 {
                env.step(|b| sem::c_beqz_rv32(b, rs1, pc, off))
            } else {
                env.step(|b| sem::c_beqz(b, rs1, pc, off))
            }
        }
        Insn::CBnez => {
            let rs1 = Gpr(crs1(w));
            let pc = env.pc;
            let off = c_b_imm(w);
            if rv32 {
                env.step(|b| sem::c_bnez_rv32(b, rs1, pc, off))
            } else {
                env.step(|b| sem::c_bnez(b, rs1, pc, off))
            }
        }
        Insn::CSlli => {
            let rd = Gpr(r(5, 7));
            let shamt = c_shamt6(w);
            if rv32 {
                env.step(|b| sem::c_slli_rv32(b, rd, shamt))
            } else {
                env.step(|b| sem::c_slli(b, rd, shamt))
            }
        }
        Insn::CLwsp => {
            let rd = Gpr(creg5(w));
            let off = c_lwsp_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_lwsp_rv32(b, rd, off))
            } else {
                env.step(|b| sem::c_lwsp(b, rd, off))
            }
        }
        Insn::CLdsp => {
            if rv32 {
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
            let rd = Gpr(creg5(w));
            let off = c_ldsp_uimm(w) as i64;
            env.step(|b| sem::c_ldsp(b, rd, off))
        }
        Insn::CSwsp => {
            // CSS 形式。rs2 は bits[6:2]。
            let rs2 = Gpr(crs2(w));
            let off = c_swsp_uimm(w) as i64;
            if rv32 {
                env.step(|b| sem::c_swsp_rv32(b, rs2, off))
            } else {
                env.step(|b| sem::c_swsp(b, rs2, off))
            }
        }
        Insn::CSdsp => {
            if rv32 {
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
            // CSS 形式。rs2 は bits[6:2]。
            let rs2 = Gpr(crs2(w));
            let off = c_sdsp_uimm(w) as i64;
            env.step(|b| sem::c_sdsp(b, rs2, off))
        }
        Insn::CSrli => {
            let rd = Gpr(crs1(w));
            let shamt = c_shamt6(w);
            if rv32 {
                env.step(|b| sem::c_srli_rv32(b, rd, shamt))
            } else {
                env.step(|b| sem::c_srli(b, rd, shamt))
            }
        }
        Insn::CSrai => {
            let rd = Gpr(crs1(w));
            let shamt = c_shamt6(w);
            if rv32 {
                env.step(|b| sem::c_srai_rv32(b, rd, shamt))
            } else {
                env.step(|b| sem::c_srai(b, rd, shamt))
            }
        }
        Insn::CAndi => {
            let rd = Gpr(crs1(w));
            let imm = c_imm6(w);
            if rv32 {
                env.step(|b| sem::c_andi_rv32(b, rd, imm))
            } else {
                env.step(|b| sem::c_andi(b, rd, imm))
            }
        }
        Insn::CSub => {
            let rd = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            if rv32 {
                env.step(|b| sem::c_sub_rv32(b, rd, rs2))
            } else {
                env.step(|b| sem::c_sub(b, rd, rs2))
            }
        }
        Insn::CXor => {
            let rd = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            if rv32 {
                env.step(|b| sem::c_xor_rv32(b, rd, rs2))
            } else {
                env.step(|b| sem::c_xor(b, rd, rs2))
            }
        }
        Insn::COr => {
            let rd = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            if rv32 {
                env.step(|b| sem::c_or_rv32(b, rd, rs2))
            } else {
                env.step(|b| sem::c_or(b, rd, rs2))
            }
        }
        Insn::CAnd => {
            let rd = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            if rv32 {
                env.step(|b| sem::c_and_rv32(b, rd, rs2))
            } else {
                env.step(|b| sem::c_and(b, rd, rs2))
            }
        }
        Insn::CZextB => {
            let rd = Gpr(crs1(w));
            if rv32 {
                env.step(|b| sem::c_zext_b_rv32(b, rd))
            } else {
                env.step(|b| sem::c_zext_b(b, rd))
            }
        }
        Insn::CSextB => {
            let rd = Gpr(crs1(w));
            if rv32 {
                env.step(|b| sem::c_sext_b_rv32(b, rd))
            } else {
                env.step(|b| sem::c_sext_b(b, rd))
            }
        }
        Insn::CZextH => {
            let rd = Gpr(crs1(w));
            if rv32 {
                env.step(|b| sem::c_zext_h_rv32(b, rd))
            } else {
                env.step(|b| sem::c_zext_h(b, rd))
            }
        }
        Insn::CSextH => {
            let rd = Gpr(crs1(w));
            if rv32 {
                env.step(|b| sem::c_sext_h_rv32(b, rd))
            } else {
                env.step(|b| sem::c_sext_h(b, rd))
            }
        }
        Insn::CZextW => {
            if rv32 {
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
            let rd = Gpr(crs1(w));
            env.step(|b| sem::c_zext_w(b, rd))
        }
        Insn::CNot => {
            let rd = Gpr(crs1(w));
            if rv32 {
                env.step(|b| sem::c_not_rv32(b, rd))
            } else {
                env.step(|b| sem::c_not(b, rd))
            }
        }
        Insn::CMul => {
            let rd = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            if rv32 {
                env.step(|b| sem::c_mul_rv32(b, rd, rs2))
            } else {
                env.step(|b| sem::c_mul(b, rd, rs2))
            }
        }
        Insn::CSubw => {
            if rv32 {
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
            let rd = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            env.step(|b| sem::c_subw(b, rd, rs2))
        }
        Insn::CAddw => {
            if rv32 {
                return Err(Outcome::Unimplemented {
                    pc: env.pc,
                    word: u128::from(word),
                });
            }
            let rd = Gpr(crs1(w));
            let rs2 = Gpr(crd3(w));
            env.step(|b| sem::c_addw(b, rd, rs2))
        }
        Insn::CJr => {
            let rs1 = Gpr(crd5(w));
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::c_jr_rv32(b, rs1, pc))
            } else {
                env.step(|b| sem::c_jr(b, rs1, pc))
            }
        }
        Insn::CMv => {
            let rd = Gpr(crd5(w));
            let rs2 = Gpr(crs2(w));
            if rv32 {
                env.step(|b| sem::c_mv_rv32(b, rd, rs2))
            } else {
                env.step(|b| sem::c_mv(b, rd, rs2))
            }
        }
        Insn::CJalr => {
            let rs1 = Gpr(crd5(w));
            let pc = env.pc;
            if rv32 {
                env.step(|b| sem::c_jalr_rv32(b, rs1, pc))
            } else {
                env.step(|b| sem::c_jalr(b, rs1, pc))
            }
        }
        Insn::CAdd => {
            let rd = Gpr(crd5(w));
            let rs2 = Gpr(crs2(w));
            if rv32 {
                env.step(|b| sem::c_add_rv32(b, rd, rs2))
            } else {
                env.step(|b| sem::c_add(b, rd, rs2))
            }
        }
        Insn::CEbreak => {
            let pc = env.pc;
            env.step(|b| sem::c_ebreak(b, pc))
        }
        _ => {
            return Err(Outcome::Unimplemented {
                pc: env.pc,
                word: u128::from(word),
            });
        }
    };
    if ok.is_err() {
        return Err(Outcome::Unimplemented {
            pc: env.pc,
            word: u128::from(word),
        });
    }
    Ok(())
}
