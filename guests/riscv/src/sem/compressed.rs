// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! RISC-V（C 拡張：RV64C/RV32C 圧縮 16 ビット命令）の意味論である。

use polyisa_sem::{Backend, Flow, W8, W16, W32, W64};

use super::fp_sd::*;
use super::rv32i_m::*;
use super::rv64i_m::*;
use super::state::*;

// C（圧縮）。各命令は対応する32ビット命令への展開である。
// Ref: SPEC-RISCV-UNPRIV (20250508) §C.
// 即値は呼び出し側で組み立て済み（バイトオフセット）として受ける。

/// C.ADDI4SPN。`addi rd, x2, uimm` に展開する。
pub fn c_addi4spn<B: Backend>(b: &mut B, rd: Gpr, uimm: i64) -> Flow<B> {
    addi(b, rd, Gpr(2), uimm)
}

/// C.LW。
pub fn c_lw<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    lw(b, rd, rs1, oimm)
}

/// C.LD。
pub fn c_ld<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    ld(b, rd, rs1, oimm)
}

/// C.SW。
pub fn c_sw<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    sw(b, rs1, rs2, oimm)
}

/// C.LBU。
pub fn c_lbu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    lbu(b, rd, rs1, oimm)
}

/// C.LH。
pub fn c_lh<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    lh(b, rd, rs1, oimm)
}

/// C.LHU。
pub fn c_lhu<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    lhu(b, rd, rs1, oimm)
}

/// C.SB。
pub fn c_sb<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    sb(b, rs1, rs2, oimm)
}

/// C.SH。
pub fn c_sh<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    sh(b, rs1, rs2, oimm)
}

/// C.SD。
pub fn c_sd<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    sd(b, rs1, rs2, oimm)
}

/// C.ADDI。`addi rd, rd, nzimm` に展開する。
pub fn c_addi<B: Backend>(b: &mut B, rd: Gpr, nzimm: i64) -> Flow<B> {
    let r = rd.0;
    addi(b, rd, Gpr(r), nzimm)
}

/// C.ADDIW。`addiw rd, rd, imm` に展開する。
pub fn c_addiw<B: Backend>(b: &mut B, rd: Gpr, imm: i64) -> Flow<B> {
    let r = rd.0;
    addiw(b, rd, Gpr(r), imm)
}

/// C.LI。`addi rd, x0, imm` に展開する。
pub fn c_li<B: Backend>(b: &mut B, rd: Gpr, imm: i64) -> Flow<B> {
    addi(b, rd, Gpr(0), imm)
}

/// C.J。`jal x0, offset` に展開する。rd=x0 捨てのため戻りの pc+2/pc+4
/// の違いは現れない。リンクを残す C.JAL と区別する。
pub fn c_j<B: Backend>(b: &mut B, pc: u64, offset: i64) -> Flow<B> {
    jal(b, Gpr(0), pc, offset)
}

/// C.BEQZ。`beq rs1, x0, offset` に展開する。
pub fn c_beqz<B: Backend>(b: &mut B, rs1: Gpr, pc: u64, offset: i64) -> Flow<B> {
    beq(b, rs1, Gpr(0), pc, offset)
}

/// C.BNEZ。`bne rs1, x0, offset` に展開する。
pub fn c_bnez<B: Backend>(b: &mut B, rs1: Gpr, pc: u64, offset: i64) -> Flow<B> {
    bne(b, rs1, Gpr(0), pc, offset)
}

/// C.SLLI。
pub fn c_slli<B: Backend>(b: &mut B, rd: Gpr, shamt: u64) -> Flow<B> {
    let r = rd.0;
    slli(b, rd, Gpr(r), shamt)
}

/// C.LWSP。`lw rd, offset(x2)` に展開する。
pub fn c_lwsp<B: Backend>(b: &mut B, rd: Gpr, oimm: i64) -> Flow<B> {
    lw(b, rd, Gpr(2), oimm)
}

/// C.LDSP。`ld rd, offset(x2)` に展開する。
pub fn c_ldsp<B: Backend>(b: &mut B, rd: Gpr, oimm: i64) -> Flow<B> {
    ld(b, rd, Gpr(2), oimm)
}

/// C.SWSP。`sw rs2, offset(x2)` に展開する。
pub fn c_swsp<B: Backend>(b: &mut B, rs2: Gpr, oimm: i64) -> Flow<B> {
    sw(b, Gpr(2), rs2, oimm)
}

/// C.SDSP。`sd rs2, offset(x2)` に展開する。
pub fn c_sdsp<B: Backend>(b: &mut B, rs2: Gpr, oimm: i64) -> Flow<B> {
    sd(b, Gpr(2), rs2, oimm)
}

/// C.FLD。
pub fn c_fld<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    fld(b, rd, rs1, oimm)
}

/// C.FSD。
pub fn c_fsd<B: Backend>(b: &mut B, rs1: Gpr, rs2: Fpr, oimm: i64) -> Flow<B> {
    fsd(b, rs1, rs2, oimm)
}

/// C.FLDSP。`fld rd, offset(x2)` に展開する。
pub fn c_fldsp<B: Backend>(b: &mut B, rd: Fpr, oimm: i64) -> Flow<B> {
    fld(b, rd, Gpr(2), oimm)
}

/// C.FSDSP。`fsd rs2, offset(x2)` に展開する。
pub fn c_fsdsp<B: Backend>(b: &mut B, rs2: Fpr, oimm: i64) -> Flow<B> {
    fsd(b, Gpr(2), rs2, oimm)
}

/// C.FLD（RV32）。アドレスは 32 ビットで包む。
pub fn c_fld_rv32<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    fld_rv32(b, rd, rs1, oimm)
}

/// C.FSD（RV32）。アドレスは 32 ビットで包む。
pub fn c_fsd_rv32<B: Backend>(b: &mut B, rs1: Gpr, rs2: Fpr, oimm: i64) -> Flow<B> {
    fsd_rv32(b, rs1, rs2, oimm)
}

/// C.FLDSP（RV32）。`fld rd, offset(x2)` に展開する。
pub fn c_fldsp_rv32<B: Backend>(b: &mut B, rd: Fpr, oimm: i64) -> Flow<B> {
    fld_rv32(b, rd, Gpr(2), oimm)
}

/// C.FSDSP（RV32）。`fsd rs2, offset(x2)` に展開する。
pub fn c_fsdsp_rv32<B: Backend>(b: &mut B, rs2: Fpr, oimm: i64) -> Flow<B> {
    fsd_rv32(b, Gpr(2), rs2, oimm)
}

/// C.SRLI。
pub fn c_srli<B: Backend>(b: &mut B, rd: Gpr, shamt: u64) -> Flow<B> {
    let r = rd.0;
    srli(b, rd, Gpr(r), shamt)
}

/// C.SRAI。
pub fn c_srai<B: Backend>(b: &mut B, rd: Gpr, shamt: u64) -> Flow<B> {
    let r = rd.0;
    srai(b, rd, Gpr(r), shamt)
}

/// C.ANDI。
pub fn c_andi<B: Backend>(b: &mut B, rd: Gpr, imm: i64) -> Flow<B> {
    let r = rd.0;
    andi(b, rd, Gpr(r), imm)
}

/// C.SUB。
pub fn c_sub<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    sub(b, rd, Gpr(r), rs2)
}

/// C.XOR。
pub fn c_xor<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    xor(b, rd, Gpr(r), rs2)
}

/// C.OR。
pub fn c_or<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    or(b, rd, Gpr(r), rs2)
}

/// C.AND。
pub fn c_and<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    and(b, rd, Gpr(r), rs2)
}

/// C.SUBW。
pub fn c_subw<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    subw(b, rd, Gpr(r), rs2)
}

/// C.ADDW。
pub fn c_addw<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    addw(b, rd, Gpr(r), rs2)
}

/// C.ZEXT.B。
pub fn c_zext_b<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x64 = read(b, rd);
    let x = b.trunc::<W64, W8>(x64);
    let s = b.zext::<W8, W64>(x);
    write(b, rd, s);
    Ok(())
}

/// C.SEXT.B。
pub fn c_sext_b<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x64 = read(b, rd);
    let x = b.trunc::<W64, W8>(x64);
    let s = b.sext::<W8, W64>(x);
    write(b, rd, s);
    Ok(())
}

/// C.ZEXT.H。
pub fn c_zext_h<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x64 = read(b, rd);
    let x = b.trunc::<W64, W16>(x64);
    let s = b.zext::<W16, W64>(x);
    write(b, rd, s);
    Ok(())
}

/// C.SEXT.H。
pub fn c_sext_h<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x64 = read(b, rd);
    let x = b.trunc::<W64, W16>(x64);
    let s = b.sext::<W16, W64>(x);
    write(b, rd, s);
    Ok(())
}

/// C.ZEXT.W。
pub fn c_zext_w<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x64 = read(b, rd);
    let x = b.trunc::<W64, W32>(x64);
    let s = b.zext::<W32, W64>(x);
    write(b, rd, s);
    Ok(())
}

/// C.NOT。
pub fn c_not<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x = read(b, rd);
    let s = b.not(x);
    write(b, rd, s);
    Ok(())
}

/// C.MUL。
pub fn c_mul<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    mul(b, rd, Gpr(r), rs2)
}

/// C.LUI / C.ADDI16SP。rd==x2で分岐する（展開先が異なるため）。
pub fn c_lui_addi16sp<B: Backend>(b: &mut B, rd: Gpr, imm: i64) -> Flow<B> {
    if rd.0 == 2 {
        addi(b, rd, Gpr(2), imm)
    } else {
        lui(b, rd, imm)
    }
}

/// C.JAL（RV32）。戻りアドレスは pc+2（16ビット命令）で、飛び先は32ビットで包む。
pub fn c_jal<B: Backend>(b: &mut B, pc: u64, offset: i64) -> Flow<B> {
    let ret = b.konst::<W32>(((pc.wrapping_add(2)) & MASK32) as u32);
    write_w(b, Gpr(1), ret);
    let target = const_w64(b, pc.wrapping_add(offset as u64) & MASK32);
    b.jump(target);
    Ok(())
}

/// C.JR。`jalr x0, 0(rs1)` に展開する。
pub fn c_jr<B: Backend>(b: &mut B, rs1: Gpr, pc: u64) -> Flow<B> {
    jalr(b, Gpr(0), rs1, pc, 0)
}

/// C.MV。`add rd, x0, rs2` に展開する。
pub fn c_mv<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    add(b, rd, Gpr(0), rs2)
}

/// C.JALR。戻りアドレスは pc+2（16ビット命令）。RV64 用で飛び先は包まない。
pub fn c_jalr<B: Backend>(b: &mut B, rs1: Gpr, pc: u64) -> Flow<B> {
    let base = read(b, rs1);
    let mask = const_w64(b, !1);
    let target = b.and(base, mask);
    let ret = const_w64(b, pc.wrapping_add(2));
    write(b, Gpr(1), ret);
    b.jump(target);
    Ok(())
}

/// C.JR（RV32）。`jalr x0, 0(rs1)` と同じで、飛び先は32ビットで包む。
pub fn c_jr_rv32<B: Backend>(b: &mut B, rs1: Gpr, pc: u64) -> Flow<B> {
    jalr_rv32(b, Gpr(0), rs1, pc, 0)
}

/// C.JALR（RV32）。戻りは (pc+2) を32ビットで包み、飛び先も32ビットで包む。
pub fn c_jalr_rv32<B: Backend>(b: &mut B, rs1: Gpr, pc: u64) -> Flow<B> {
    let base = read(b, rs1);
    let b32 = b.trunc::<W64, W32>(base);
    let addr = b.zext::<W32, W64>(b32);
    let mask = const_w64(b, !1);
    let target = b.and(addr, mask);
    let ret = b.konst::<W32>(((pc.wrapping_add(2)) & MASK32) as u32);
    write_w(b, Gpr(1), ret);
    b.jump(target);
    Ok(())
}

/// C.ADD。`add rd, rd, rs2` に展開する。
pub fn c_add<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    add(b, rd, Gpr(r), rs2)
}

/// C.EBREAK。`ebreak` と同じ。
pub fn c_ebreak<B: Backend>(b: &mut B, pc: u64) -> Flow<B> {
    ebreak(b, pc)
}

/// C.FLW。RV64 側の実行器（RV32 は事前振り分けで c_flw_rv32 を使う）。
/// 単精度ロード。
pub fn c_flw<B: Backend>(b: &mut B, rd: Fpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    flw(b, rd, rs1, oimm)
}

/// C.FSW。RV64 側の実行器（RV32 は事前振り分けで c_fsw_rv32 を使う）。
/// 単精度ストア。
pub fn c_fsw<B: Backend>(b: &mut B, rs1: Gpr, rs2: Fpr, oimm: i64) -> Flow<B> {
    fsw(b, rs1, rs2, oimm)
}

// C（RV32）。GPR は下位 32 ビットに符号拡張して置く。

/// C.LW（RV32）。
pub fn c_lw_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    lw_rv32(b, rd, rs1, oimm)
}

/// C.SW（RV32）。
pub fn c_sw_rv32<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    sw_rv32(b, rs1, rs2, oimm)
}

/// C.ADDI（RV32）。`addi rd, rd, nzimm` に展開する。
pub fn c_addi_rv32<B: Backend>(b: &mut B, rd: Gpr, nzimm: i64) -> Flow<B> {
    let r = rd.0;
    addi_rv32(b, rd, Gpr(r), nzimm)
}

/// C.LI（RV32）。`addi rd, x0, imm` に展開する。
pub fn c_li_rv32<B: Backend>(b: &mut B, rd: Gpr, imm: i64) -> Flow<B> {
    addi_rv32(b, rd, Gpr(0), imm)
}

/// C.LUI / C.ADDI16SP（RV32）。
pub fn c_lui_addi16sp_rv32<B: Backend>(b: &mut B, rd: Gpr, imm: i64) -> Flow<B> {
    if rd.0 == 2 {
        addi_rv32(b, rd, Gpr(2), imm)
    } else {
        lui_rv32(b, rd, imm)
    }
}

/// C.LUI（RV32）。
pub fn c_lui_rv32<B: Backend>(b: &mut B, rd: Gpr, imm: i64) -> Flow<B> {
    lui_rv32(b, rd, imm)
}

/// C.J（RV32）。`jal x0, offset` に展開する。
pub fn c_j_rv32<B: Backend>(b: &mut B, pc: u64, offset: i64) -> Flow<B> {
    jal_rv32(b, Gpr(0), pc, offset)
}

/// C.BEQZ（RV32）。
pub fn c_beqz_rv32<B: Backend>(b: &mut B, rs1: Gpr, pc: u64, offset: i64) -> Flow<B> {
    beq_rv32(b, rs1, Gpr(0), pc, offset)
}

/// C.BNEZ（RV32）。
pub fn c_bnez_rv32<B: Backend>(b: &mut B, rs1: Gpr, pc: u64, offset: i64) -> Flow<B> {
    bne_rv32(b, rs1, Gpr(0), pc, offset)
}

/// C.SLLI（RV32）。
pub fn c_slli_rv32<B: Backend>(b: &mut B, rd: Gpr, shamt: u64) -> Flow<B> {
    let r = rd.0;
    slli_rv32(b, rd, Gpr(r), shamt)
}

/// C.LWSP（RV32）。
pub fn c_lwsp_rv32<B: Backend>(b: &mut B, rd: Gpr, oimm: i64) -> Flow<B> {
    lw_rv32(b, rd, Gpr(2), oimm)
}

/// C.SWSP（RV32）。
pub fn c_swsp_rv32<B: Backend>(b: &mut B, rs2: Gpr, oimm: i64) -> Flow<B> {
    sw_rv32(b, Gpr(2), rs2, oimm)
}

/// C.SRLI（RV32）。
pub fn c_srli_rv32<B: Backend>(b: &mut B, rd: Gpr, shamt: u64) -> Flow<B> {
    let r = rd.0;
    srli_rv32(b, rd, Gpr(r), shamt)
}

/// C.SRAI（RV32）。
pub fn c_srai_rv32<B: Backend>(b: &mut B, rd: Gpr, shamt: u64) -> Flow<B> {
    let r = rd.0;
    srai_rv32(b, rd, Gpr(r), shamt)
}

/// C.ANDI（RV32）。
pub fn c_andi_rv32<B: Backend>(b: &mut B, rd: Gpr, imm: i64) -> Flow<B> {
    let r = rd.0;
    andi_rv32(b, rd, Gpr(r), imm)
}

/// C.SUB（RV32）。
pub fn c_sub_rv32<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    sub_rv32(b, rd, Gpr(r), rs2)
}

/// C.XOR（RV32）。
pub fn c_xor_rv32<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    xor_rv32(b, rd, Gpr(r), rs2)
}

/// C.OR（RV32）。
pub fn c_or_rv32<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    or_rv32(b, rd, Gpr(r), rs2)
}

/// C.AND（RV32）。
pub fn c_and_rv32<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    and_rv32(b, rd, Gpr(r), rs2)
}

/// C.MV（RV32）。
pub fn c_mv_rv32<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    add_rv32(b, rd, Gpr(0), rs2)
}

/// C.ADD（RV32）。
pub fn c_add_rv32<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    add_rv32(b, rd, Gpr(r), rs2)
}

/// C.LBU（RV32）。
pub fn c_lbu_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    lbu_rv32(b, rd, rs1, oimm)
}

/// C.LH（RV32）。
pub fn c_lh_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    lh_rv32(b, rd, rs1, oimm)
}

/// C.LHU（RV32）。
pub fn c_lhu_rv32<B: Backend>(b: &mut B, rd: Gpr, rs1: Gpr, oimm: i64) -> Flow<B> {
    lhu_rv32(b, rd, rs1, oimm)
}

/// C.SB（RV32）。
pub fn c_sb_rv32<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    sb_rv32(b, rs1, rs2, oimm)
}

/// C.SH（RV32）。
pub fn c_sh_rv32<B: Backend>(b: &mut B, rs1: Gpr, rs2: Gpr, oimm: i64) -> Flow<B> {
    sh_rv32(b, rs1, rs2, oimm)
}

/// C.ZEXT.B（RV32）。
pub fn c_zext_b_rv32<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x64 = read(b, rd);
    let x32 = b.trunc::<W64, W32>(x64);
    let x = b.trunc::<W32, W8>(x32);
    let s = b.zext::<W8, W32>(x);
    write_w(b, rd, s);
    Ok(())
}

/// C.SEXT.B（RV32）。
pub fn c_sext_b_rv32<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x64 = read(b, rd);
    let x32 = b.trunc::<W64, W32>(x64);
    let x = b.trunc::<W32, W8>(x32);
    let s = b.sext::<W8, W32>(x);
    write_w(b, rd, s);
    Ok(())
}

/// C.ZEXT.H（RV32）。
pub fn c_zext_h_rv32<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x64 = read(b, rd);
    let x32 = b.trunc::<W64, W32>(x64);
    let x = b.trunc::<W32, W16>(x32);
    let s = b.zext::<W16, W32>(x);
    write_w(b, rd, s);
    Ok(())
}

/// C.SEXT.H（RV32）。
pub fn c_sext_h_rv32<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x64 = read(b, rd);
    let x32 = b.trunc::<W64, W32>(x64);
    let x = b.trunc::<W32, W16>(x32);
    let s = b.sext::<W16, W32>(x);
    write_w(b, rd, s);
    Ok(())
}

/// C.NOT（RV32）。
pub fn c_not_rv32<B: Backend>(b: &mut B, rd: Gpr) -> Flow<B> {
    let x = read_w(b, rd);
    let s = b.not(x);
    write_w(b, rd, s);
    Ok(())
}

/// C.MUL（RV32）。
pub fn c_mul_rv32<B: Backend>(b: &mut B, rd: Gpr, rs2: Gpr) -> Flow<B> {
    let r = rd.0;
    mul_rv32(b, rd, Gpr(r), rs2)
}

/// C.FLWSP。RV64 側の実行器（RV32 は事前振り分けで c_flwsp_rv32 を使う）。
/// `flw rd, offset(x2)` に展開する。
pub fn c_flwsp<B: Backend>(b: &mut B, rd: Fpr, oimm: i64) -> Flow<B> {
    flw(b, rd, Gpr(2), oimm)
}

/// C.FSWSP。RV64 側の実行器（RV32 は事前振り分けで c_fswsp_rv32 を使う）。
/// `fsw rs2, offset(x2)` に展開する。
pub fn c_fswsp<B: Backend>(b: &mut B, rs2: Fpr, oimm: i64) -> Flow<B> {
    fsw(b, Gpr(2), rs2, oimm)
}
