// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 従来経路の SSE・XMM・x87 命令ディスパッチである。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::sem;
use polyisa_sem::Backend;

#[allow(clippy::too_many_lines, unused_variables)]
pub(super) fn dispatch_simd_x87<B: Backend>(
    b: &mut B,
    insn: Insn,
    ctx: &super::legacy_dispatch::LegacyCtx,
) -> Option<Result<(), B::Exit>> {
    let super::legacy_dispatch::LegacyCtx {
        eip,
        word,
        nbytes,
        off,
        is64,
        rex,
        has66,
        has_f2,
        rep,
        seg,
        rex_w,
    } = *ctx;
    let imm32 = || ctx.imm32();
    let disp8 = || ctx.disp8();
    let disp32 = || ctx.disp32();
    let modrm = || ctx.modrm();
    let reg = || ctx.reg();
    let rm = || ctx.rm();
    let modrm0f = || ctx.modrm0f();
    let xmm_reg = || ctx.xmm_reg();
    let xmm_reg_r = || ctx.xmm_reg_r();
    let xmm_rm_b = || ctx.xmm_rm_b();
    let rm0f = || ctx.rm0f();
    let sib0f_shift = || ctx.sib0f_shift();
    let sib0f_idx = || ctx.sib0f_idx();
    let sib0f_base = || ctx.sib0f_base();
    let sib0f_no_index = || ctx.sib0f_no_index();
    let reg0f_as_gpr = || ctx.reg0f_as_gpr();
    let push_r = || ctx.push_r();
    let sib_shift = || ctx.sib_shift();
    let sib_idx = || ctx.sib_idx();
    let sib_base = || ctx.sib_base();
    let no_index = || ctx.no_index();
    let _ = (
        eip,
        word,
        nbytes,
        off,
        is64,
        rex,
        has66,
        has_f2,
        rep,
        seg,
        rex_w,
        &imm32,
        &disp8,
        &disp32,
        &modrm,
        &reg,
        &rm,
        &modrm0f,
        &xmm_reg,
        &xmm_reg_r,
        &xmm_rm_b,
        &rm0f,
        &sib0f_shift,
        &sib0f_idx,
        &sib0f_base,
        &sib0f_no_index,
        &reg0f_as_gpr,
        &push_r,
        &sib_shift,
        &sib_idx,
        &sib_base,
        &no_index,
    );
    let r: Result<(), B::Exit> = match insn {
        Insn::FstpM64Sibd => {
            // DD /3 SIB mod=01。seq 0x4d3169 の fstpl 0x8(%rsp)。
            if no_index() {
                sem::fstp_m64_mem8(b, sib_base(), disp8())
            } else {
                sem::fstp_m64_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::FaddSt => {
            // D8 C0+i。seq 0x4d097d の D8 C0 は FADD ST(0), ST(0)。
            sem::fadd_st(b, (word & 7) as u8)
        }
        Insn::FmulpSt => {
            // DE C8+i。seq 0x4018c7 の DE C9 は FMULP ST(1)。
            sem::fmulp_st(b, (word & 7) as u8)
        }
        Insn::FsubpSt => {
            // DE E8+i。seq 0x4d0c51 の DE E9 は FSUBP ST(1), ST(0)。
            sem::fsubp_st(b, (word & 7) as u8)
        }
        Insn::FildM64Sib => {
            // DF /5 SIB mod=00 [base+index*scale]。seq 0x4018c4 の fildq (%rsp)。
            if no_index() {
                sem::fild_m64_memnd(b, sib_base())
            } else {
                sem::fild_m64_sib(b, sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::FildM64Sibd => {
            // DF /5 SIB mod=01。seq 0x4d0c4d の fildq 0x30(%rsp)。
            if no_index() {
                sem::fild_m64_mem8(b, sib_base(), disp8())
            } else {
                sem::fild_m64_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::FistpM64Sibd => {
            // DF /7 SIB mod=01。seq 0x4d0c31 の fistpq 0x30(%rsp)。
            if no_index() {
                sem::fistp_m64_mem8(b, sib_base(), disp8())
            } else {
                sem::fistp_m64_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::FildM32Sibd => {
            // DB /0 SIB mod=01 [base+index*scale+disp8]。seq 0x4018bc 対応。
            if no_index() {
                sem::fild_m32_mem8(b, sib_base(), disp8())
            } else {
                sem::fild_m32_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::FstpSt => {
            // DD D8+i。seq 0x4024ee の DD D8 は FSTP ST(0)。
            sem::fstp_st(b, (word & 7) as u8)
        }
        Insn::FstpM80Sibd => {
            // DB /7 SIB mod=01。seq 0x4d74d7 の fstpt 0x20(%rsp)。
            if no_index() {
                sem::fstp_m80_mem8(b, sib_base(), disp8())
            } else {
                sem::fstp_m80_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::FstpM80Sibd32 => {
            // DB /7 SIB mod=10。seq 0x4d0874 の fstpt 0x1d80(%rsp)。
            if no_index() {
                sem::fstp_m80_mem32(b, sib_base(), disp32())
            } else {
                sem::fstp_m80_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::FstpM80Sib => {
            // DB /7 SIB mod=00。seq 0x4d0869 の fstpt (%rsp)。
            if no_index() {
                sem::fstp_m80_memnd(b, sib_base())
            } else {
                sem::fstp_m80_sib(b, sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::FstpM80Memnd => {
            // DB /7 mod=00 [base]。seq 0x4d0725 の fstpt (%rdi)。
            sem::fstp_m80_memnd(b, rm())
        }
        Insn::FldM64Memnd => {
            // DD /0 mod=00 [base]。seq 0x4d0723 の fldl (%rax)。
            sem::fld_m64_memnd(b, rm())
        }
        Insn::FldM64Sib => {
            // DD /0 SIB mod=00。awk length 0x401b17 の fld QWORD PTR [rsp]。
            if no_index() {
                sem::fld_m64_memnd(b, sib_base())
            } else {
                sem::fld_m64_sib(b, sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::FldM32Rip => {
            // D9 /0 mod=00 rm=101 [RIP+disp32]。seq 0x402335 対応。disp は下位32 LE.
            let disp = (word as u32).swap_bytes() as i32;
            if is64 {
                sem::fld_m32_rip(b, eip as u64 + nbytes, disp)
            } else {
                sem::fld_m32_abs(b, (word as u32).swap_bytes())
            }
        }
        Insn::Fldz => {
            // D9 EE。seq 0x4d097f の fldz。
            sem::fldz(b)
        }
        Insn::FxchSt => {
            // D9 C8+i。seq 0x4d0981 の D9 C9 は FXCH ST(1)。
            sem::fxch_st(b, (word & 7) as u8)
        }
        Insn::FucomiSt => {
            // DB E8+i。seq 0x4d0983 の DB E9 は FUCOMI ST(0), ST(1)。
            sem::fucomi_st(b, (word & 7) as u8)
        }
        Insn::FucomipSt => {
            // DF E8+i。dd 0x4d0ea6 の DF E9 は FUCOMIP ST(0), ST(1)。
            sem::fucomip_st(b, (word & 7) as u8)
        }
        Insn::FmulM32Rip => {
            // D8 /1 mod=00 rm=101。seq 0x4d0bf4 の fmuls disp32(%rip)。
            let disp = (word as u32).swap_bytes() as i32;
            if is64 {
                sem::fmul_m32_rip(b, eip as u64 + nbytes, disp)
            } else {
                sem::fmul_m32_abs(b, (word as u32).swap_bytes())
            }
        }
        Insn::FldSt => {
            // D9 C0+i。seq 0x4d0867 の D9 C0 は FLD ST(0)。
            sem::fld_st(b, (word & 7) as u8)
        }
        Insn::FldM80Rip => {
            // DB /5 mod=00 rm=5。dd 0x4d0e58 の fldt [rip+disp]。
            let disp = (word as u32).swap_bytes() as i32;
            if is64 {
                sem::fld_m80_rip(b, eip as u64 + nbytes, disp)
            } else {
                sem::fld_m80_abs(b, (word as u32).swap_bytes())
            }
        }
        Insn::FldM80Sib => {
            // DB /5 SIB mod=00。seq 0x4d74d4 の fldt (%rsp)。
            if no_index() {
                sem::fld_m80_memnd(b, sib_base())
            } else {
                sem::fld_m80_sib(b, sib_base(), sib_idx(), sib_shift())
            }
        }
        Insn::FldM80Sibd => {
            // DB /5 SIB mod=01。seq 0x4d7466 の fldt 0x20(%rsp)。
            if no_index() {
                sem::fld_m80_mem8(b, sib_base(), disp8())
            } else {
                sem::fld_m80_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::FldM80Sibd32 => {
            // DB /5 SIB mod=10。seq 0x4d0853 の fldt 0x1d80(%rsp)。
            if no_index() {
                sem::fld_m80_mem32(b, sib_base(), disp32())
            } else {
                sem::fld_m80_sibd32(b, sib_base(), sib_idx(), sib_shift(), disp32())
            }
        }
        Insn::Movsd => {
            if rep {
                if rex_w {
                    sem::rep_movsq(b, eip)
                } else {
                    sem::rep_movsd(b, eip)
                }
            } else if rex_w {
                sem::movsq_single(b)
            } else {
                sem::movsd_single(b)
            }
        }
        Insn::MovdXmm => {
            // 66 0F 6E /r reg-direct。REX.W では MOVQ xmm,r64 (64ビット) として振る舞う。
            // strtod が double ビット列を GPR 経由で XMM に組むのに使う。
            if rex_w {
                sem::movq_xmm_r64(b, xmm_reg_r(), rm0f())
            } else {
                sem::movd_xmm_gpr32(b, xmm_reg_r(), rm0f())
            }
        }
        Insn::MovdXmmM32 => {
            // 0F6E modrm + disp32 (mod=10 RBP)。disp は low32 LE? Actually word 56b: [0F][6E][modrm][disp0..3] (7B). disp = low32 LE? low32 = disp BE? Use disp32() which is (word as u32).swap? Wait word low32 = disp BE? For 56b word, low32 = disp (4B). disp32() = (word as u32).swap_bytes() as i32. Good (since low32 is disp). Good.
            sem::movd_xmm_m32(b, xmm_reg_r(), rm0f(), disp32())
        }
        Insn::MovdXmmRip => {
            // 66 0F 6E 05 + disp32 (mod=00 RIP)。dst は reg フィールド。
            if is64 {
                sem::movd_xmm_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
            } else {
                sem::movd_xmm_abs(b, xmm_reg_r(), imm32())
            }
        }
        Insn::Punpcklbw => sem::punpcklbw(b, xmm_reg_r(), xmm_rm_b()),
        Insn::Punpcklwd => sem::punpcklwd(b, xmm_reg_r(), xmm_rm_b()),
        Insn::Punpckldq => sem::punpckldq(b, xmm_reg_r(), xmm_rm_b()),
        Insn::MovqM64XmmRip => {
            if is64 {
                sem::movq_m64_xmm_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
            } else {
                sem::movq_m64_xmm_abs(b, xmm_reg_r(), imm32())
            }
        }
        Insn::MovqM64XmmMemnd => sem::movq_m64_xmm_memnd(b, xmm_reg_r(), rm0f()),
        Insn::MovqM64XmmMem8 => sem::movq_m64_xmm_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        Insn::MovqM64XmmMem32 => sem::movq_m64_xmm_mem32(b, xmm_reg_r(), rm0f(), disp32()),
        Insn::MovqXmmM64Rip => {
            if is64 {
                sem::movq_xmm_m64_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
            } else {
                sem::movq_xmm_m64_abs(b, xmm_reg_r(), imm32())
            }
        }
        // MOVQ xmm,[base+disp8] (F3 0F 7E mod=01、4B)。dst は reg フィールド。
        Insn::MovqXmmM64Mem8 => sem::movq_xmm_m64_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        // MOVHPS xmm,[base+disp8] (0F 16 mod=01、4B。66 付き MOVHPD と共用)。dst は reg フィールド。
        Insn::MovhpsXmmM64Mem8 => sem::movhps_xmm_m64_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        // MOVLPD xmm,[base] (66 0F 12 mod=00、3B)。dst は reg フィールド。
        Insn::MovlpdXmmM64Memnd => sem::movlpd_xmm_m64_memnd(b, xmm_reg_r(), rm0f()),
        Insn::Pshufd => {
            let imm = (word & 0xff) as u8;
            // F2 接頭辞では PSHUFLW として振る舞う (0F 70 共有のため Insn を共用).
            if has_f2 {
                sem::pshuflw_xmm(b, xmm_reg_r(), xmm_rm_b(), imm)
            } else {
                sem::pshufd(b, xmm_reg_r(), xmm_rm_b(), imm)
            }
        }
        Insn::Pslldq => {
            let imm = (word & 0xff) as u8;
            // 0F 73 /7: dst は rm フィールド (reg=111 は拡張子)。xmm_reg() は 7 になるため使わない。
            sem::pslldq_xmm(b, xmm_rm_b(), imm)
        }
        Insn::Psrldq => {
            let imm = (word & 0xff) as u8;
            // 0F 73 /3: dst は rm フィールド (reg=011 は拡張子)。
            sem::psrldq_xmm(b, xmm_rm_b(), imm)
        }
        Insn::Psubb => sem::psubb_xmm(b, xmm_reg_r(), xmm_rm_b()),
        // PADDB xmm,xmm (66 0F FC /r reg-direct)。REX.R/B で 8-15 に拡張する。
        Insn::Paddb => sem::paddb_xmm(b, xmm_reg_r(), xmm_rm_b()),
        // PCMPGTB xmm,xmm (66 0F 64 /r reg-direct)。REX.R/B で 8-15 に拡張する。
        Insn::Pcmpgtb => sem::pcmpgtb_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::Pxor => sem::pxor_xmm(b, xmm_reg_r(), xmm_rm_b()),
        // XORPS xmm,xmm (0F 57 /r reg-direct)。PXOR と等価。
        Insn::Xorps => sem::pxor_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::Pand => sem::pand_xmm(b, xmm_reg_r(), xmm_rm_b()),
        // ANDPD (66 0F 54) は PAND と等価のため意味論を共有する。
        Insn::Andpd => sem::pand_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::AndpdRip => sem::andpd_xmm_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32()),
        // PANDN xmm,xmm (66 0F DF /r reg-direct)。REX.R/B で 8-15 に拡張する。
        Insn::Pandn => sem::pandn_xmm(b, xmm_reg_r(), xmm_rm_b()),
        // CVTSI2SD xmm,r64 (F2 REX.W 0F 2A /r reg-direct)。F2 は剥がし済み。
        Insn::Cvtsi2sdR64 => sem::cvtsi2sd_r64(b, xmm_reg_r(), rm0f()),
        Insn::Cvtsi2sdM32Mem8 => {
            // CVTSI2SD xmm,m32/m64 [base+disp8] (F2 0F 2A mod=01)。F2 は剥がし済み。
            if rex_w {
                sem::cvtsi2sd_xmm_m64_mem8(b, xmm_reg_r(), rm0f(), disp8())
            } else {
                sem::cvtsi2sd_xmm_m32_mem8(b, xmm_reg_r(), rm0f(), disp8())
            }
        }
        Insn::Cvtsi2sdM32Sibd => {
            // F2 0F 2A SIB mod=01。ntpd 0x42cb2f の cvtsi2sdq 0x8(%rsp), %xmm0。
            if sib0f_no_index() {
                if rex_w {
                    sem::cvtsi2sd_xmm_m64_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
                } else {
                    sem::cvtsi2sd_xmm_m32_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
                }
            } else if rex_w {
                sem::cvtsi2sd_xmm_m64_sibd(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp8(),
                )
            } else {
                sem::cvtsi2sd_xmm_m32_sibd(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp8(),
                )
            }
        }
        Insn::Cvtsi2sdM32Sib => {
            // F2 0F 2A SIB mod=00。ntpd 0x42cb3e の cvtsi2sdq (%rsp), %xmm1。base=5 は別長。
            if sib0f_no_index() {
                if rex_w {
                    sem::cvtsi2sd_xmm_m64_memnd(b, xmm_reg_r(), sib0f_base())
                } else {
                    sem::cvtsi2sd_xmm_m32_memnd(b, xmm_reg_r(), sib0f_base())
                }
            } else if rex_w {
                sem::cvtsi2sd_xmm_m64_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
            } else {
                sem::cvtsi2sd_xmm_m32_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
            }
        }
        // ADDSD xmm,xmm (F2 0F 58 /r reg-direct)。F2 は剥がし済み。
        Insn::Addsd => sem::addsd_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::AddsdM64Sib => {
            // F2 0F 58 SIB mod=00 [base+index*scale] (4B)。no_index は [base].
            if sib0f_no_index() {
                sem::addsd_xmm_m64_memnd(b, xmm_reg_r(), sib0f_base())
            } else {
                sem::addsd_xmm_m64_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
            }
        }
        Insn::AddsdXmmM64Sibd => {
            // F2 0F 58 SIB mod=01。seq 0x499253 の addsd 0x10(%rsp), %xmm0。
            if sib0f_no_index() {
                sem::addsd_xmm_m64_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
            } else {
                sem::addsd_xmm_m64_sibd(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp8(),
                )
            }
        }
        Insn::AddsdXmmM64Rip => {
            // F2 0F 58 05 + disp32 (mod=00 RIP)。F2 は剥がし済み。
            if is64 {
                sem::addsd_xmm_m64_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
            } else {
                sem::addsd_xmm_m64_abs(b, xmm_reg_r(), imm32())
            }
        }
        Insn::AddsdXmmM64Mem32 => {
            // F2 0F 58 /r mod=10。awk log 0x4c163e の addsd xmm3, [rdx+disp32]。
            sem::addsd_xmm_m64_mem32(b, xmm_reg_r(), rm0f(), disp32())
        }
        Insn::AddsdXmmM64Memnd => {
            // F2 0F 58 /r mod=00 [base]。ntpd 0x42c1d3 対応。
            sem::addsd_xmm_m64_memnd(b, xmm_reg_r(), rm0f())
        }
        Insn::AddsdXmmM64Mem8 => {
            // F2 0F 58 /r mod=01 [base+disp8]。ntpd の F2 0F 58 40 10。
            sem::addsd_xmm_m64_mem8(b, xmm_reg_r(), rm0f(), disp8())
        }
        // SUBSD xmm,xmm (F2 0F 5C /r reg-direct)。F2 は剥がし済み。
        Insn::Subsd => sem::subsd_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::SubsdXmmM64Rip => {
            // F2 0F 5C 05 + disp32。awk substr 0x4a3cbb の subsd xmm0, [rip+disp32]。
            if is64 {
                sem::subsd_xmm_m64_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
            } else {
                sem::subsd_xmm_m64_abs(b, xmm_reg_r(), imm32())
            }
        }
        Insn::SubsdXmmM64Mem32 => {
            // F2 0F 5C /r mod=10。awk log 0x4c161e の subsd xmm2, [rcx+disp32]。
            sem::subsd_xmm_m64_mem32(b, xmm_reg_r(), rm0f(), disp32())
        }
        Insn::SubsdXmmM64Sibd => {
            // F2 0F 5C SIB mod=01。awk の 2^3 が 0x4c199c で使う subsd xmm0, [rsp+0x10]。
            if sib0f_no_index() {
                sem::subsd_xmm_m64_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
            } else {
                sem::subsd_xmm_m64_sibd(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp8(),
                )
            }
        }
        Insn::SubsdXmmM64Mem8 => {
            // F2 0F 5C /r mod=01 [base+disp8]。ntpd 0x42c1ce 対応。
            sem::subsd_xmm_m64_mem8(b, xmm_reg_r(), rm0f(), disp8())
        }
        Insn::SubsdXmmM64Sibd32 => {
            // F2 0F 5C SIB mod=10。ntpd 0x42c207 の subsd xmm2, [rdi+rax*1+0x80]。
            if sib0f_no_index() {
                sem::subsd_xmm_m64_mem32(b, xmm_reg_r(), sib0f_base(), disp32())
            } else {
                sem::subsd_xmm_m64_sibd32(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp32(),
                )
            }
        }
        // MULSD xmm,xmm (F2 0F 59 /r reg-direct)。F2 は剥がし済み。
        Insn::Mulsd => sem::mulsd_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::Sqrtsd => sem::sqrtsd_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::Cvtsd2ss => {
            // F2 0F 5A = CVTSD2SS、F3 0F 5A = CVTSS2SD（同一 ModRM 形）。ntpd 0x42c158 対応。
            if rep {
                sem::cvtss2sd_xmm(b, xmm_reg_r(), xmm_rm_b())
            } else {
                sem::cvtsd2ss_xmm(b, xmm_reg_r(), xmm_rm_b())
            }
        }
        Insn::Cvtss2sdM32 => {
            // F3 0F 5A mod=00。od -tfF 0x4973b5 の cvtss2sd xmm0, [rbx]。F2 は m64 からの CVTSD2SS。
            if rep {
                sem::cvtss2sd_xmm_m32(b, xmm_reg_r(), rm0f())
            } else {
                sem::cvtsd2ss_xmm_m64(b, xmm_reg_r(), rm0f())
            }
        }
        Insn::MulsdM64Sib => {
            // F2 0F 59 SIB mod=00。awk 乗算 0x4a327c の mulsd xmm1, QWORD PTR [rsp]。
            if sib0f_no_index() {
                sem::mulsd_xmm_m64_memnd(b, xmm_reg_r(), sib0f_base())
            } else {
                sem::mulsd_xmm_m64_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
            }
        }
        Insn::MulsdXmmM64Rip => {
            // F2 0F 59 05 + disp32 (mod=00 RIP)。F2 は剥がし済み。
            if is64 {
                sem::mulsd_xmm_m64_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
            } else {
                sem::mulsd_xmm_m64_abs(b, xmm_reg_r(), imm32())
            }
        }
        Insn::MulsdXmmM64Mem32 => {
            // F2 0F 59 /r mod=10。awk log 0x4c1636 の mulsd xmm2, [rdx+disp32]。
            sem::mulsd_xmm_m64_mem32(b, xmm_reg_r(), rm0f(), disp32())
        }
        Insn::Divsd => sem::divsd_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::Minsd => sem::minsd_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::DivsdXmmM64Rip => {
            // F2 0F 5E 05 + disp32。dd 0x4928e8 の divsd xmm0, [rip+disp]。
            if is64 {
                sem::divsd_xmm_m64_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
            } else {
                sem::divsd_xmm_m64_abs(b, xmm_reg_r(), imm32())
            }
        }
        Insn::MulsdXmmM64Sibd => {
            // F2 0F 59 SIB mod=01。seq 0x49924a の mulsd 0x8(%rsp), %xmm0。
            if sib0f_no_index() {
                sem::mulsd_xmm_m64_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
            } else {
                sem::mulsd_xmm_m64_sibd(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp8(),
                )
            }
        }
        // COMISD xmm,xmm (66 0F 2F /r reg-direct)。
        Insn::Comisd => sem::comisd_xmm(b, xmm_reg_r(), xmm_rm_b()),
        // UCOMISD (66 0F 2E) は順序なしの旗が等価のため COMISD と意味論を共有する。
        Insn::Ucomisd => sem::comisd_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::UcomisdMemnd => sem::ucomisd_xmm_memnd(b, xmm_reg_r(), rm0f()),
        Insn::UcomisdMem8 => sem::ucomisd_xmm_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        Insn::UcomisdMem32 => sem::ucomisd_xmm_mem32(b, xmm_reg_r(), rm0f(), disp32()),
        Insn::UcomisdRip => sem::ucomisd_xmm_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32()),
        // CVTTSD2SI r64,xmm (F2 REX.W 0F 2C /r reg-direct)。F2 は剥がし済み。
        Insn::Cvttsd2siR64 => sem::cvttsd2si_r64(b, reg0f_as_gpr(), xmm_rm_b()),
        Insn::Cvttsd2siM64Sib => {
            // F2 REX.W 0F 2C /r SIB mod=00。awk int 0x4a345e の cvttsd2si rax, [rsp]。
            if sib0f_no_index() {
                if rex_w {
                    sem::cvttsd2si_r64_memnd(b, reg0f_as_gpr(), sib0f_base())
                } else {
                    sem::cvttsd2si_r32_memnd(b, reg0f_as_gpr(), sib0f_base())
                }
            } else if rex_w {
                sem::cvttsd2si_r64_sib(b, reg0f_as_gpr(), sib0f_base(), sib0f_idx(), sib0f_shift())
            } else {
                sem::cvttsd2si_r32_sib(b, reg0f_as_gpr(), sib0f_base(), sib0f_idx(), sib0f_shift())
            }
        }
        Insn::Pminub => sem::pminub_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::Pmaxub => sem::pmaxub_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::PminubMemnd => sem::pminub_xmm_memnd(b, xmm_reg_r(), rm0f()),
        Insn::PminubMem8 => sem::pminub_xmm_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        Insn::PminubMem32 => sem::pminub_xmm_mem32(b, xmm_reg_r(), rm0f(), disp32()),
        Insn::FnstcwMemnd => sem::fnstcw_memnd(b, rm()),
        Insn::FnstcwMem8 => sem::fnstcw_mem8(b, rm(), disp8()),
        Insn::FnstcwSibd => {
            // D9 /7 SIB mod=01。seq 0x4d0c17 の fnstcw 0x4e(%rsp)。
            if no_index() {
                sem::fnstcw_mem8(b, sib_base(), disp8())
            } else {
                sem::fnstcw_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::FnstcwMem32 => sem::fnstcw_mem32(b, rm(), disp32()),
        Insn::FldcwMemnd => sem::fldcw_memnd(b, rm()),
        Insn::FldcwMem8 => sem::fldcw_mem8(b, rm(), disp8()),
        Insn::FldcwSibd => {
            // D9 /5 SIB mod=01。seq 0x4d0c2d の fldcw 0x4c(%rsp)。
            if no_index() {
                sem::fldcw_mem8(b, sib_base(), disp8())
            } else {
                sem::fldcw_sibd(b, sib_base(), sib_idx(), sib_shift(), disp8())
            }
        }
        Insn::FldcwMem32 => sem::fldcw_mem32(b, rm(), disp32()),
        Insn::Pcmpeqb => sem::pcmpeqb_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::Pcmpeqd => sem::pcmpeqd_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::Por => sem::por_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::PcmpeqbMemnd => sem::pcmpeqb_xmm_memnd(b, xmm_reg_r(), rm0f()),
        Insn::PcmpeqbMem8 => sem::pcmpeqb_xmm_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        Insn::PcmpeqbMem32 => sem::pcmpeqb_xmm_mem32(b, xmm_reg_r(), rm0f(), disp32()),
        Insn::PorMemnd => sem::por_xmm_memnd(b, xmm_reg_r(), rm0f()),
        Insn::PorMem8 => sem::por_xmm_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        Insn::PorMem32 => sem::por_xmm_mem32(b, xmm_reg_r(), rm0f(), disp32()),
        Insn::PorSibd32 => {
            // POR xmm,m128 SIB+disp32 (66 0F EB mod=10 rm=100)。grep 0x43d15b 対応。
            if sib0f_no_index() {
                sem::por_xmm_mem32(b, xmm_reg_r(), sib0f_base(), disp32())
            } else {
                sem::por_xmm_sibd32(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp32(),
                )
            }
        }
        Insn::Pmovmskb => {
            if rex_w {
                sem::pmovmskb_r64(b, reg0f_as_gpr(), xmm_rm_b())
            } else {
                sem::pmovmskb_r32(b, reg0f_as_gpr(), xmm_rm_b())
            }
        }
        Insn::Punpcklqdq => sem::punpcklqdq(b, xmm_reg_r(), xmm_rm_b()),
        Insn::MovupsLoadSibd32 => {
            if has_f2 {
                if sib0f_no_index() {
                    sem::movsd_load_mem32(b, xmm_reg_r(), sib0f_base(), disp32())
                } else {
                    sem::movsd_load_sibd32(
                        b,
                        xmm_reg_r(),
                        sib0f_base(),
                        sib0f_idx(),
                        sib0f_shift(),
                        disp32(),
                    )
                }
            } else if sib0f_no_index() {
                sem::movups_load_mem32(b, xmm_reg_r(), sib0f_base(), disp32())
            } else {
                sem::movups_load_sibd32(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp32(),
                )
            }
        }
        Insn::MovupsStoreSibd32 => {
            if has_f2 {
                if sib0f_no_index() {
                    sem::movsd_store_mem32(b, xmm_reg_r(), sib0f_base(), disp32())
                } else {
                    sem::movsd_store_sibd32(
                        b,
                        xmm_reg_r(),
                        sib0f_base(),
                        sib0f_idx(),
                        sib0f_shift(),
                        disp32(),
                    )
                }
            } else if sib0f_no_index() {
                sem::movups_store_mem32(b, xmm_reg_r(), sib0f_base(), disp32())
            } else {
                sem::movups_store_sibd32(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp32(),
                )
            }
        }
        Insn::MovapsStoreSib => {
            // 0F 29 SIB mod=00。od 0x49788f 対応。MOVUPS と同じ 128 ビット転送。
            if sib0f_no_index() {
                sem::movups_store_memnd(b, xmm_reg_r(), sib0f_base())
            } else {
                sem::movups_store_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
            }
        }
        Insn::MovapsStoreSibd => {
            // 0F 29 SIB mod=01。sed 0x400d19 対応。
            if sib0f_no_index() {
                sem::movups_store_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
            } else {
                sem::movups_store_sibd(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp8(),
                )
            }
        }
        Insn::MovapsStoreSibd32 => {
            if sib0f_no_index() {
                sem::movups_store_mem32(b, xmm_reg_r(), sib0f_base(), disp32())
            } else {
                sem::movups_store_sibd32(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp32(),
                )
            }
        }
        Insn::MovqR64Xmm => sem::movq_r64_xmm(b, rm0f(), xmm_reg_r()),
        // MOVSD (F2 0F 10/11) は下位64のみ転送し上位64は保持するため has_f2 で分岐する。
        Insn::MovupsLoadXmm => {
            if has_f2 {
                sem::movsd_xmm_xmm(b, xmm_reg_r(), xmm_rm_b())
            } else {
                sem::movups_xmm_xmm(b, xmm_reg_r(), xmm_rm_b())
            }
        }
        Insn::MovupsStoreXmm => {
            if has_f2 {
                sem::movsd_xmm_xmm(b, xmm_rm_b(), xmm_reg_r())
            } else {
                sem::movups_xmm_xmm(b, xmm_rm_b(), xmm_reg_r())
            }
        }
        Insn::MovupsLoadMemnd => {
            if has_f2 {
                sem::movsd_load_memnd(b, xmm_reg_r(), rm0f())
            } else {
                sem::movups_load_memnd(b, xmm_reg_r(), rm0f())
            }
        }
        Insn::MovupsStoreMemnd => {
            if has_f2 {
                sem::movsd_store_memnd(b, xmm_reg_r(), rm0f())
            } else {
                sem::movups_store_memnd(b, xmm_reg_r(), rm0f())
            }
        }
        Insn::MovupsLoadMem8 => {
            if has_f2 {
                sem::movsd_load_mem8(b, xmm_reg_r(), rm0f(), disp8())
            } else {
                sem::movups_load_mem8(b, xmm_reg_r(), rm0f(), disp8())
            }
        }
        Insn::MovupsStoreMem8 => {
            if has_f2 {
                sem::movsd_store_mem8(b, xmm_reg_r(), rm0f(), disp8())
            } else {
                sem::movups_store_mem8(b, xmm_reg_r(), rm0f(), disp8())
            }
        }
        Insn::MovupsLoadMem32 => {
            if has_f2 {
                sem::movsd_load_mem32(b, xmm_reg_r(), rm0f(), disp32())
            } else {
                sem::movups_load_mem32(b, xmm_reg_r(), rm0f(), disp32())
            }
        }
        Insn::MovupsStoreMem32 => {
            if has_f2 {
                sem::movsd_store_mem32(b, xmm_reg_r(), rm0f(), disp32())
            } else {
                sem::movups_store_mem32(b, xmm_reg_r(), rm0f(), disp32())
            }
        }
        // MOVDQU (F3 0F 6F) は16B非整列転送で MOVUPS と等価のため意味論を共有する。
        Insn::MovdquLoadXmm => sem::movups_xmm_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::MovdquLoadMem8 => sem::movups_load_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        Insn::MovdquLoadMemnd => sem::movups_load_memnd(b, xmm_reg_r(), rm0f()),
        Insn::MovdquLoadMem32 => sem::movups_load_mem32(b, xmm_reg_r(), rm0f(), disp32()),
        Insn::MovdquLoadSib => {
            if sib0f_no_index() {
                sem::movups_load_memnd(b, xmm_reg_r(), sib0f_base())
            } else {
                sem::movups_load_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
            }
        }
        // MOVDQU m128,xmm (F3 0F 7F) は16B非整列転送で MOVUPS と等価のため意味論を共有する。
        // MOVDQA m128,xmm (66 0F 7F) も等価のため共用する。
        Insn::MovdquStoreXmm => sem::movups_xmm_xmm(b, xmm_rm_b(), xmm_reg_r()),
        Insn::MovdquStoreMemnd => sem::movups_store_memnd(b, xmm_reg_r(), rm0f()),
        Insn::MovdquStoreMem8 => sem::movups_store_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        Insn::MovdquStoreMem32 => sem::movups_store_mem32(b, xmm_reg_r(), rm0f(), disp32()),
        Insn::MovdquStoreSib => {
            if sib0f_no_index() {
                sem::movups_store_memnd(b, xmm_reg_r(), sib0f_base())
            } else {
                sem::movups_store_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
            }
        }
        // MOVDQA (66 0F 6F) は16B転送で MOVUPS と等価のため意味論を共有する。
        // mod=00/01/10 は Movdqu とバイト列が同一のため decode は Movdqu 側に寄る。
        // 66 接頭辞の許可のみ行い、分岐は Movdqu 側で処理する。
        Insn::MovdqaLoadRip => sem::movups_load_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32()),
        Insn::MovupsLoadSibabs => {
            // 0F 10 SIB mod=00 base=101。awk exp 0x4c12f4 の movsd xmm3, [rcx*8+disp32]。
            if sib0f_no_index() {
                if has_f2 {
                    sem::movsd_load_abs(b, xmm_reg_r(), disp32() as u32)
                } else {
                    sem::movups_load_abs(b, xmm_reg_r(), disp32() as u32)
                }
            } else if has_f2 {
                sem::movsd_load_sibabs(b, xmm_reg_r(), sib0f_idx(), sib0f_shift(), disp32())
            } else {
                sem::movups_load_sibabs(b, xmm_reg_r(), sib0f_idx(), sib0f_shift(), disp32())
            }
        }
        Insn::MovupsLoadSib => {
            if has_f2 {
                if sib0f_no_index() {
                    sem::movsd_load_memnd(b, xmm_reg_r(), sib0f_base())
                } else {
                    sem::movsd_load_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
                }
            } else if sib0f_no_index() {
                sem::movups_load_memnd(b, xmm_reg_r(), sib0f_base())
            } else {
                sem::movups_load_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
            }
        }
        Insn::MovupsStoreSib => {
            if has_f2 {
                if sib0f_no_index() {
                    sem::movsd_store_memnd(b, xmm_reg_r(), sib0f_base())
                } else {
                    sem::movsd_store_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
                }
            } else if sib0f_no_index() {
                sem::movups_store_memnd(b, xmm_reg_r(), sib0f_base())
            } else {
                sem::movups_store_sib(b, xmm_reg_r(), sib0f_base(), sib0f_idx(), sib0f_shift())
            }
        }
        Insn::MovupsLoadSibd => {
            if has_f2 {
                if sib0f_no_index() {
                    sem::movsd_load_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
                } else {
                    sem::movsd_load_sibd(
                        b,
                        xmm_reg_r(),
                        sib0f_base(),
                        sib0f_idx(),
                        sib0f_shift(),
                        disp8(),
                    )
                }
            } else if sib0f_no_index() {
                sem::movups_load_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
            } else {
                sem::movups_load_sibd(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp8(),
                )
            }
        }
        Insn::MovapsLoadSibd => {
            // 0F 28 SIB mod=01。diff -q 0x4a55eb の movaps 0x50(%rsp), %xmm0。
            if sib0f_no_index() {
                sem::movups_load_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
            } else {
                sem::movups_load_sibd(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp8(),
                )
            }
        }
        Insn::MovupsStoreSibd => {
            if has_f2 {
                if sib0f_no_index() {
                    sem::movsd_store_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
                } else {
                    sem::movsd_store_sibd(
                        b,
                        xmm_reg_r(),
                        sib0f_base(),
                        sib0f_idx(),
                        sib0f_shift(),
                        disp8(),
                    )
                }
            } else if sib0f_no_index() {
                sem::movups_store_mem8(b, xmm_reg_r(), sib0f_base(), disp8())
            } else {
                sem::movups_store_sibd(
                    b,
                    xmm_reg_r(),
                    sib0f_base(),
                    sib0f_idx(),
                    sib0f_shift(),
                    disp8(),
                )
            }
        }
        Insn::MovntdqStoreMemnd => sem::movups_store_memnd(b, xmm_reg_r(), rm0f()),
        Insn::MovntdqStoreMem8 => sem::movups_store_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        Insn::MovapsStoreMemnd => sem::movups_store_memnd(b, xmm_reg_r(), rm0f()),
        Insn::MovapsStoreMem8 => sem::movups_store_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        Insn::MovapsStoreMem32 => sem::movaps_store_mem32(b, xmm_reg_r(), rm0f(), disp32()),
        Insn::MovapsStoreRip => {
            sem::movups_store_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
        }
        Insn::MovapsLoadMemnd => sem::movups_load_memnd(b, xmm_reg_r(), rm0f()),
        Insn::MovapsLoadMem8 => sem::movups_load_mem8(b, xmm_reg_r(), rm0f(), disp8()),
        Insn::MovapsLoadMem32 => sem::movups_load_mem32(b, xmm_reg_r(), rm0f(), disp32()),
        Insn::MovapsLoadRip => sem::movups_load_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32()),
        Insn::MovapsLoadXmm => sem::movups_xmm_xmm(b, xmm_reg_r(), xmm_rm_b()),
        Insn::MovupsLoadRip => {
            if has_f2 {
                if is64 {
                    sem::movsd_load_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
                } else {
                    sem::movsd_load_abs(b, xmm_reg(), imm32())
                }
            } else if is64 {
                sem::movups_load_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
            } else {
                sem::movups_load_abs(b, xmm_reg(), imm32())
            }
        }
        Insn::MovupsStoreRip => {
            if has_f2 {
                if is64 {
                    sem::movsd_store_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
                } else {
                    sem::movsd_store_abs(b, xmm_reg(), imm32())
                }
            } else if is64 {
                sem::movups_store_rip(b, xmm_reg_r(), eip as u64 + nbytes, disp32())
            } else {
                sem::movups_store_abs(b, xmm_reg(), imm32())
            }
        }
        _ => return None,
    };
    Some(r)
}
