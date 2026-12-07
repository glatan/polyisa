// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! オペコード表（map）経路の SSE・AVX・EVEX・MMX・3DNow!・暗号命令ディスパッチである。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::decode::Rm;
use polyisa_guest_x86::sem::{self, Gpr};
use polyisa_guest_x86::sem_ea;
use polyisa_sem::{Backend, W8, W16, W32, W64};

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(super) fn dispatch_map_simd<B: Backend>(
    b: &mut B,
    d: &polyisa_guest_x86::MapDec,
    ea: &Rm<B::V<W64>>,
    reg: Gpr,
    w: u8,
    vw: u8,
    seg: u64,
    m64: bool,
) -> Result<Option<bool>, B::Exit> {
    let _ = m64;
    let r: Result<(), B::Exit> = match d.insn {
        // ===== SSE/SSE2（0F 系）=====
        Insn::MovupsXvWv
        | Insn::MovupdXvWv
        | Insn::MovapsXvWv
        | Insn::MovapdXvWv
        | Insn::MovdqaXvWv
        | Insn::MovdquXvWv => sem_ea::mov_x_w(b, d, ea),
        Insn::MovupsWvXv
        | Insn::MovupdWvXv
        | Insn::MovapsWvXv
        | Insn::MovapdWvXv
        | Insn::MovdqaWvXv
        | Insn::MovdquWvXv
        | Insn::MovntpsWvXv
        | Insn::MovntpdWvXv
        | Insn::MovntdqWvXv => sem_ea::mov_w_x(b, d, ea),
        // EVEX の VMOVDQU32/64。要素幅は EVEX.W（d.vex_w）。
        Insn::VmovupsXvWvEvex
        | Insn::VmovupsXvWvEvexVl
        | Insn::VmovapsXvWvEvex
        | Insn::VmovapsXvWvEvexVl => sem_ea::emovdqu(b, d, ea, false, false),
        Insn::VmovupdXvWvEvex
        | Insn::VmovupdXvWvEvexVl
        | Insn::VmovapdXvWvEvex
        | Insn::VmovapdXvWvEvexVl => sem_ea::emovdqu(b, d, ea, false, true),
        Insn::VmovupsWvXvEvex
        | Insn::VmovupsWvXvEvexVl
        | Insn::VmovapsWvXvEvex
        | Insn::VmovapsWvXvEvexVl => sem_ea::emovdqu(b, d, ea, true, false),
        Insn::VmovupdWvXvEvex
        | Insn::VmovupdWvXvEvexVl
        | Insn::VmovapdWvXvEvex
        | Insn::VmovapdWvXvEvexVl => sem_ea::emovdqu(b, d, ea, true, true),
        Insn::Vmovdqu32XvWv
        | Insn::Vmovdqu32XvWvVl
        | Insn::Vmovdqa32XvWv
        | Insn::Vmovdqa32XvWvVl => sem_ea::emovdqu(b, d, ea, false, d.vex_w),
        Insn::Vmovdqu8XvWv | Insn::Vmovdqu8XvWvVl => sem_ea::emovdqu_bw(b, d, ea, false, 8),
        Insn::Vmovdqu32WvXv
        | Insn::Vmovdqu32WvXvVl
        | Insn::Vmovdqa32WvXv
        | Insn::Vmovdqa32WvXvVl => sem_ea::emovdqu(b, d, ea, true, d.vex_w),
        Insn::Vmovdqu8WvXv | Insn::Vmovdqu8WvXvVl => sem_ea::emovdqu_bw(b, d, ea, true, 8),
        // EVEX パック演算は efloat/eint/elogic/eabs の腕に統合
        // （同名の VEX 変種と Insn を共有するため `d.evex` で分岐する）。
        Insn::VmovssXvHvWvEvex => sem_ea::emovs(b, d, ea, 32, false),
        Insn::VmovsdXvHvWvEvex => sem_ea::emovs(b, d, ea, 64, false),
        Insn::VmovssWvHvXvEvex => sem_ea::emovs(b, d, ea, 32, true),
        Insn::VmovsdWvHvXvEvex => sem_ea::emovs(b, d, ea, 64, true),
        Insn::MovssXvWv => sem_ea::movs_ld(b, d, ea, 32),
        Insn::MovsdXvWv => sem_ea::movs_ld(b, d, ea, 64),
        Insn::MovssWvXv => sem_ea::movs_st(b, d, ea, 32),
        Insn::MovsdWvXv => sem_ea::movs_st(b, d, ea, 64),
        Insn::MovlpsXvWv | Insn::MovlpdXvWv | Insn::MovddupXvWv | Insn::MovsldupXvWv => {
            sem_ea::movl_d(b, d, ea)
        }
        Insn::MovlpsWvXv | Insn::MovlpdWvXv => sem_ea::movl_st(b, d, ea),
        Insn::MovhpsXvWv | Insn::MovhpdXvWv | Insn::MovshdupXvWv => sem_ea::movh_d(b, d, ea),
        Insn::MovhlpsXvXv => sem_ea::movhlps_d(b, d, ea),
        Insn::MovlhpsXvXv => sem_ea::movlhps_d(b, d, ea),
        Insn::MovhpsWvXv | Insn::MovhpdWvXv => sem_ea::movh_st(b, d, ea),
        Insn::MovqXvWv => sem_ea::movq_x_w(b, d, ea),
        Insn::MovqWvXv => sem_ea::movq_w_x(b, d, ea),
        Insn::Movdq2qPvXv => sem_ea::movdq2q(b, d, ea),
        Insn::Movq2dqXvQv => sem_ea::movq2dq(b, d, ea),
        Insn::MovdXvEv => sem_ea::movd_x_e(b, d, ea),
        Insn::MovdEvXv => sem_ea::movd_e_x(b, d, ea),
        Insn::MovmskpsGvWv => sem_ea::movmsk(b, 32, d, ea),
        Insn::MovmskpdGvWv => sem_ea::movmsk(b, 64, d, ea),
        Insn::PmovmskbGvWv => sem_ea::movmsk(b, 8, d, ea),
        Insn::UcomissXvWv | Insn::ComissXvWv | Insn::VucomissXvWv | Insn::VcomissXvWv => {
            sem_ea::ucomis(b, 32, d, ea)
        }
        Insn::UcomisdXvWv | Insn::ComisdXvWv | Insn::VucomisdXvWv | Insn::VcomisdXvWv => {
            sem_ea::ucomis(b, 64, d, ea)
        }
        Insn::VcomxssXvWv | Insn::VucomxssXvWv => sem_ea::vcomx(b, 32, d, ea),
        Insn::VcomxsdXvWv | Insn::VucomxsdXvWv => sem_ea::vcomx(b, 64, d, ea),
        Insn::VcomxshXvWv | Insn::VucomxshXvWv => sem_ea::vcomx(b, 16, d, ea),
        Insn::RsqrtpsXvWv => sem_ea::rcp_rs(b, true, d, ea),
        Insn::RcppsXvWv => sem_ea::rcp_rs(b, false, d, ea),
        Insn::RsqrtssXvWv => sem_ea::rcp_rs_s(b, true, d, ea),
        Insn::RcpssXvWv => sem_ea::rcp_rs_s(b, false, d, ea),
        Insn::Cvtpi2psXvQv => sem_ea::cvtpi2ps(b, d, ea),
        Insn::Cvtpi2pdXvQv => sem_ea::cvtpi2pd(b, d, ea),
        Insn::Cvttps2piPvWv => sem_ea::cvtps2pi(b, true, d, ea),
        Insn::Cvtps2piPvWv => sem_ea::cvtps2pi(b, false, d, ea),
        Insn::Cvttpd2piPvWv => sem_ea::cvtpd2pi(b, true, d, ea),
        Insn::Cvtpd2piPvWv => sem_ea::cvtpd2pi(b, false, d, ea),
        Insn::Cvtsi2ssXvEv => sem_ea::cvtsi(b, 32, d, ea),
        Insn::Cvtsi2sdXvEv => sem_ea::cvtsi(b, 64, d, ea),
        Insn::Vcvtusi2ssXvHvEv => sem_ea::ecvtusi(b, 32, d, ea),
        Insn::Vcvtusi2sdXvHvEv => sem_ea::ecvtusi(b, 64, d, ea),
        Insn::Vcvttss2usiGvWv => sem_ea::ecvttusi(b, 32, d, ea, reg),
        Insn::Vcvttsd2usiGvWv => sem_ea::ecvttusi(b, 64, d, ea, reg),
        Insn::Cvttss2siGvWv => sem_ea::cvtf2i(b, 32, true, d, ea, reg),
        Insn::Cvttsd2siGvWv => sem_ea::cvtf2i(b, 64, true, d, ea, reg),
        Insn::Cvtss2siGvWv => sem_ea::cvtf2i(b, 32, false, d, ea, reg),
        Insn::Cvtsd2siGvWv => sem_ea::cvtf2i(b, 64, false, d, ea, reg),
        Insn::Cvtps2pdXvWv => sem_ea::cvtff(b, true, false, d, ea),
        Insn::Cvtss2sdXvWv => sem_ea::cvtff(b, true, true, d, ea),
        Insn::Cvtpd2psXvWv => sem_ea::cvtff(b, false, false, d, ea),
        Insn::Cvtsd2ssXvWv => sem_ea::cvtff(b, false, true, d, ea),
        Insn::CmppsXvWvIb => sem_ea::pfloat(b, sem_ea::Fop::Cmp(d.imm as u8), 32, d, ea),
        Insn::CmppdXvWvIb => sem_ea::pfloat(b, sem_ea::Fop::Cmp(d.imm as u8), 64, d, ea),
        Insn::CmpssXvWvIb => sem_ea::scmp(b, 32, d.imm as u8, d, ea),
        Insn::CmpsdXvWvIb => sem_ea::scmp(b, 64, d.imm as u8, d, ea),
        Insn::AndpsXvWv | Insn::AndpdXvWv | Insn::PandXvWv => {
            sem_ea::logic128(b, sem_ea::Lop::And, d, ea)
        }
        Insn::AndnpsXvWv | Insn::AndnpdXvWv | Insn::PandnXvWv => {
            sem_ea::logic128(b, sem_ea::Lop::Andn, d, ea)
        }
        Insn::OrpsXvWv | Insn::OrpdXvWv | Insn::PorXvWv => {
            sem_ea::logic128(b, sem_ea::Lop::Or, d, ea)
        }
        Insn::XorpsXvWv | Insn::XorpdXvWv | Insn::PxorXvWv => {
            sem_ea::logic128(b, sem_ea::Lop::Xor, d, ea)
        }
        Insn::PshufdXvWvIb => sem_ea::pshuf(b, 0, d.imm as u8, d, ea),
        Insn::PshufhwXvWvIb => sem_ea::pshuf(b, 1, d.imm as u8, d, ea),
        Insn::PshuflwXvWvIb => sem_ea::pshuf(b, 2, d.imm as u8, d, ea),
        Insn::ShufpsXvWvIb => sem_ea::shufp(b, false, d.imm as u8, d, ea),
        Insn::ShufpdXvWvIb => sem_ea::shufp(b, true, d.imm as u8, d, ea),
        Insn::PunpcklbwXvWv => sem_ea::punpck(b, 8, false, d, ea),
        Insn::PunpcklwdXvWv => sem_ea::punpck(b, 16, false, d, ea),
        Insn::PunpckldqXvWv => sem_ea::punpck(b, 32, false, d, ea),
        Insn::PunpcklqdqXvWv => sem_ea::punpck(b, 64, false, d, ea),
        Insn::UnpcklpsXvWv => sem_ea::punpck(b, 32, false, d, ea),
        Insn::UnpcklpdXvWv => sem_ea::punpck(b, 64, false, d, ea),
        Insn::UnpckhpsXvWv => sem_ea::punpck(b, 32, true, d, ea),
        Insn::UnpckhpdXvWv => sem_ea::punpck(b, 64, true, d, ea),
        Insn::PunpckhbwXvWv => sem_ea::punpck(b, 8, true, d, ea),
        Insn::PunpckhwdXvWv => sem_ea::punpck(b, 16, true, d, ea),
        Insn::PunpckhdqXvWv => sem_ea::punpck(b, 32, true, d, ea),
        Insn::PunpckhqdqXvWv => sem_ea::punpck(b, 64, true, d, ea),
        Insn::PinsrwXvEwIb => sem_ea::pinsrw(b, d.imm as u8, d, ea),
        Insn::PextrwGvWvIb => sem_ea::pextrw(b, d.imm as u8, d, ea, reg),
        // パック浮動小数点。
        Insn::SqrtpsXvWv => sem_ea::pfloat(b, sem_ea::Fop::Sqrt, 32, d, ea),
        Insn::SqrtpdXvWv => sem_ea::pfloat(b, sem_ea::Fop::Sqrt, 64, d, ea),
        Insn::SqrtssXvWv => sem_ea::sfloat(b, sem_ea::Fop::Sqrt, 32, d, ea),
        Insn::SqrtsdXvWv => sem_ea::sfloat(b, sem_ea::Fop::Sqrt, 64, d, ea),
        Insn::AddpsXvWv => sem_ea::pfloat(b, sem_ea::Fop::Add, 32, d, ea),
        Insn::AddpdXvWv => sem_ea::pfloat(b, sem_ea::Fop::Add, 64, d, ea),
        Insn::AddssXvWv => sem_ea::sfloat(b, sem_ea::Fop::Add, 32, d, ea),
        Insn::AddsdXvWv => sem_ea::sfloat(b, sem_ea::Fop::Add, 64, d, ea),
        Insn::MulpsXvWv => sem_ea::pfloat(b, sem_ea::Fop::Mul, 32, d, ea),
        Insn::MulpdXvWv => sem_ea::pfloat(b, sem_ea::Fop::Mul, 64, d, ea),
        Insn::MulssXvWv => sem_ea::sfloat(b, sem_ea::Fop::Mul, 32, d, ea),
        Insn::MulsdXvWv => sem_ea::sfloat(b, sem_ea::Fop::Mul, 64, d, ea),
        Insn::SubpsXvWv => sem_ea::pfloat(b, sem_ea::Fop::Sub, 32, d, ea),
        Insn::SubpdXvWv => sem_ea::pfloat(b, sem_ea::Fop::Sub, 64, d, ea),
        Insn::SubssXvWv => sem_ea::sfloat(b, sem_ea::Fop::Sub, 32, d, ea),
        Insn::SubsdXvWv => sem_ea::sfloat(b, sem_ea::Fop::Sub, 64, d, ea),
        Insn::MinpsXvWv => sem_ea::pfloat(b, sem_ea::Fop::Min, 32, d, ea),
        Insn::MinpdXvWv => sem_ea::pfloat(b, sem_ea::Fop::Min, 64, d, ea),
        Insn::MinssXvWv => sem_ea::sfloat(b, sem_ea::Fop::Min, 32, d, ea),
        Insn::MinsdXvWv => sem_ea::sfloat(b, sem_ea::Fop::Min, 64, d, ea),
        Insn::DivpsXvWv => sem_ea::pfloat(b, sem_ea::Fop::Div, 32, d, ea),
        Insn::DivpdXvWv => sem_ea::pfloat(b, sem_ea::Fop::Div, 64, d, ea),
        Insn::DivssXvWv => sem_ea::sfloat(b, sem_ea::Fop::Div, 32, d, ea),
        Insn::DivsdXvWv => sem_ea::sfloat(b, sem_ea::Fop::Div, 64, d, ea),
        Insn::MaxpsXvWv => sem_ea::pfloat(b, sem_ea::Fop::Max, 32, d, ea),
        Insn::MaxpdXvWv => sem_ea::pfloat(b, sem_ea::Fop::Max, 64, d, ea),
        Insn::MaxssXvWv => sem_ea::sfloat(b, sem_ea::Fop::Max, 32, d, ea),
        Insn::MaxsdXvWv => sem_ea::sfloat(b, sem_ea::Fop::Max, 64, d, ea),
        // ===== VEX エンコード（AVX 基本形）=====
        Insn::Vzeroupper => sem_ea::vzero(b, false),
        Insn::Vzeroall => sem_ea::vzero(b, true),
        Insn::VmovupsXvWv | Insn::VmovupdXvWv | Insn::VmovdqaXvWv | Insn::VmovdquXvWv => {
            sem_ea::vmov_x_w(b, d, ea)
        }
        Insn::VmovupsWvXv | Insn::VmovupdWvXv | Insn::VmovdqaWvXv | Insn::VmovdquWvXv => {
            sem_ea::vmov_w_x(b, d, ea)
        }
        Insn::VmovssXvHvWv => sem_ea::vmovs_ld(b, d, ea, 32),
        Insn::VmovsdXvHvWv => sem_ea::vmovs_ld(b, d, ea, 64),
        Insn::VmovssWvHvXv => sem_ea::vmovs_st(b, d, ea, 32),
        Insn::VmovsdWvHvXv => sem_ea::vmovs_st(b, d, ea, 64),
        Insn::VsqrtpsXvWv => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Sqrt, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Sqrt, 32, d, ea)
            }
        }
        Insn::VsqrtpdXvWv => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Sqrt, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Sqrt, 64, d, ea)
            }
        }
        Insn::VsqrtssXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Sqrt, 32, d, ea),
        Insn::VsqrtsdXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Sqrt, 64, d, ea),
        Insn::VaddpsXvHvWv => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Add, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Add, 32, d, ea)
            }
        }
        Insn::VaddpdXvHvWv => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Add, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Add, 64, d, ea)
            }
        }
        Insn::VaddssXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Add, 32, d, ea),
        Insn::VaddsdXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Add, 64, d, ea),
        Insn::VmulpsXvHvWv => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Mul, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Mul, 32, d, ea)
            }
        }
        Insn::VmulpdXvHvWv => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Mul, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Mul, 64, d, ea)
            }
        }
        Insn::VmulssXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Mul, 32, d, ea),
        Insn::VmulsdXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Mul, 64, d, ea),
        Insn::VsubpsXvHvWv => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Sub, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Sub, 32, d, ea)
            }
        }
        Insn::VsubpdXvHvWv => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Sub, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Sub, 64, d, ea)
            }
        }
        Insn::VsubssXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Sub, 32, d, ea),
        Insn::VsubsdXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Sub, 64, d, ea),
        Insn::VminpsXvHvWv | Insn::VminpsXvHvWvEvexvl => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Min, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Min, 32, d, ea)
            }
        }
        Insn::VminpdXvHvWv | Insn::VminpdXvHvWvEvexvl => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Min, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Min, 64, d, ea)
            }
        }
        Insn::VminssXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Min, 32, d, ea),
        Insn::VminsdXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Min, 64, d, ea),
        Insn::VdivpsXvHvWv => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Div, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Div, 32, d, ea)
            }
        }
        Insn::VdivpdXvHvWv => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Div, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Div, 64, d, ea)
            }
        }
        Insn::VdivssXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Div, 32, d, ea),
        Insn::VdivsdXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Div, 64, d, ea),
        Insn::VmaxpsXvHvWv | Insn::VmaxpsXvHvWvEvexvl => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Max, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Max, 32, d, ea)
            }
        }
        Insn::VmaxpdXvHvWv | Insn::VmaxpdXvHvWvEvexvl => {
            if d.evex {
                sem_ea::efloat(b, sem_ea::Fop::Max, d, ea)
            } else {
                sem_ea::vpfloat(b, sem_ea::Fop::Max, 64, d, ea)
            }
        }
        Insn::VmaxssXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Max, 32, d, ea),
        Insn::VmaxsdXvHvWv => sem_ea::vsfloat(b, sem_ea::Fop::Max, 64, d, ea),
        // SSE3 の水平加減算と ADDSUB の VEX 形。
        Insn::VhaddpsXvHvWv => sem_ea::vphaddsub_f(b, false, 32, d, ea),
        Insn::VhaddpdXvHvWv => sem_ea::vphaddsub_f(b, false, 64, d, ea),
        Insn::VhsubpsXvHvWv => sem_ea::vphaddsub_f(b, true, 32, d, ea),
        Insn::VhsubpdXvHvWv => sem_ea::vphaddsub_f(b, true, 64, d, ea),
        Insn::VaddsubpsXvHvWv => sem_ea::vaddsub(b, 32, d, ea),
        Insn::VaddsubpdXvHvWv => sem_ea::vaddsub(b, 64, d, ea),
        Insn::VandpsXvHvWv | Insn::VandpdXvHvWv | Insn::VpandXvHvWv => {
            sem_ea::vlogic(b, sem_ea::Lop::And, d, ea)
        }
        Insn::VandnpsXvHvWv | Insn::VandnpdXvHvWv | Insn::VpandnXvHvWv => {
            sem_ea::vlogic(b, sem_ea::Lop::Andn, d, ea)
        }
        Insn::VorpsXvHvWv | Insn::VorpdXvHvWv | Insn::VporXvHvWv => {
            sem_ea::vlogic(b, sem_ea::Lop::Or, d, ea)
        }
        Insn::VxorpsXvHvWv | Insn::VxorpdXvHvWv | Insn::VpxorXvHvWv => {
            sem_ea::vlogic(b, sem_ea::Lop::Xor, d, ea)
        }
        // パック整数。
        Insn::PcmpeqbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::PcmpeqwXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::PcmpeqdXvWv => sem_ea::pint::<B, W32>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::PcmpgtbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::PcmpgtwXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::PcmpgtdXvWv => sem_ea::pint::<B, W32>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::PaddqXvWv => sem_ea::pint::<B, W64>(b, sem_ea::Iop::Add, d, ea),
        Insn::PmullwXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::MulLo, d, ea),
        Insn::PsubusbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::SubSatU, d, ea),
        Insn::PsubuswXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::SubSatU, d, ea),
        Insn::PaddusbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::AddSatU, d, ea),
        Insn::PadduswXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::AddSatU, d, ea),
        Insn::PsubsbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::SubSatS, d, ea),
        Insn::PsubswXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::SubSatS, d, ea),
        Insn::PaddsbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::AddSatS, d, ea),
        Insn::PaddswXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::AddSatS, d, ea),
        Insn::PminubXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::MinU, d, ea),
        Insn::PmaxubXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::MaxU, d, ea),
        Insn::PminswXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::MinS, d, ea),
        Insn::PmaxswXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::MaxS, d, ea),
        Insn::PavgbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::Avg, d, ea),
        Insn::PavgwXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::Avg, d, ea),
        Insn::PsubbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::Sub, d, ea),
        Insn::PsubwXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::Sub, d, ea),
        Insn::PsubdXvWv => sem_ea::pint::<B, W32>(b, sem_ea::Iop::Sub, d, ea),
        Insn::PsubqXvWv => sem_ea::pint::<B, W64>(b, sem_ea::Iop::Sub, d, ea),
        Insn::PaddbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::Add, d, ea),
        Insn::PaddwXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::Add, d, ea),
        Insn::PadddXvWv => sem_ea::pint::<B, W32>(b, sem_ea::Iop::Add, d, ea),
        Insn::PmulhuwXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::MulHiU, d, ea),
        Insn::PmulhwXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::MulHiS, d, ea),
        Insn::PmuludqXvWv => sem_ea::pmuludq(b, d, ea),
        Insn::PmaddwdXvWv => sem_ea::pmaddwd(b, d, ea),
        Insn::PsadbwXvWv => sem_ea::psadbw(b, d, ea),
        // VEX の 3 オペランド・パック整数演算（B1b-1）。
        Insn::VpcmpeqbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::VpcmpeqwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::VpcmpeqdXvHvWv => sem_ea::vpint::<B, W32>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::VpcmpeqqXvHvWv => sem_ea::vpint::<B, W64>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::VpcmpgtbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::VpcmpgtwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::VpcmpgtdXvHvWv => sem_ea::vpint::<B, W32>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::VpcmpgtqXvHvWv => sem_ea::vpint::<B, W64>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::VpaddqXvHvWv | Insn::VpaddqXvHvWvEvexvl => {
            if d.evex {
                sem_ea::eint(b, sem_ea::Iop::Add, d, ea)
            } else {
                sem_ea::vpint::<B, W64>(b, sem_ea::Iop::Add, d, ea)
            }
        }
        Insn::VpmullwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::MulLo, d, ea),
        Insn::VpmulldXvHvWv | Insn::VpmulldXvHvWvEvexvl => {
            if d.evex {
                sem_ea::eint(b, sem_ea::Iop::MulLo, d, ea)
            } else {
                sem_ea::vpint::<B, W32>(b, sem_ea::Iop::MulLo, d, ea)
            }
        }
        Insn::VpmulhuwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::MulHiU, d, ea),
        Insn::VpmulhwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::MulHiS, d, ea),
        Insn::VpavgbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::Avg, d, ea),
        Insn::VpavgwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::Avg, d, ea),
        Insn::VpsubusbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::SubSatU, d, ea),
        Insn::VpsubuswXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::SubSatU, d, ea),
        Insn::VpaddusbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::AddSatU, d, ea),
        Insn::VpadduswXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::AddSatU, d, ea),
        Insn::VpsubsbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::SubSatS, d, ea),
        Insn::VpsubswXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::SubSatS, d, ea),
        Insn::VpaddsbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::AddSatS, d, ea),
        Insn::VpaddswXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::AddSatS, d, ea),
        Insn::VpminubXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::MinU, d, ea),
        Insn::VpmaxubXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::MaxU, d, ea),
        Insn::VpminswXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::MinS, d, ea),
        Insn::VpmaxswXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::MaxS, d, ea),
        Insn::VpminsbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::MinS, d, ea),
        Insn::VpminsdXvHvWv | Insn::VpminsdXvHvWvEvexvl => {
            if d.evex {
                sem_ea::eint(b, sem_ea::Iop::MinS, d, ea)
            } else {
                sem_ea::vpint::<B, W32>(b, sem_ea::Iop::MinS, d, ea)
            }
        }
        Insn::VpminuwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::MinU, d, ea),
        Insn::VpminudXvHvWv | Insn::VpminudXvHvWvEvexvl => {
            if d.evex {
                sem_ea::eint(b, sem_ea::Iop::MinU, d, ea)
            } else {
                sem_ea::vpint::<B, W32>(b, sem_ea::Iop::MinU, d, ea)
            }
        }
        Insn::VpmaxsbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::MaxS, d, ea),
        Insn::VpmaxsdXvHvWv | Insn::VpmaxsdXvHvWvEvexvl => {
            if d.evex {
                sem_ea::eint(b, sem_ea::Iop::MaxS, d, ea)
            } else {
                sem_ea::vpint::<B, W32>(b, sem_ea::Iop::MaxS, d, ea)
            }
        }
        Insn::VpmaxuwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::MaxU, d, ea),
        Insn::VpmaxudXvHvWv | Insn::VpmaxudXvHvWvEvexvl => {
            if d.evex {
                sem_ea::eint(b, sem_ea::Iop::MaxU, d, ea)
            } else {
                sem_ea::vpint::<B, W32>(b, sem_ea::Iop::MaxU, d, ea)
            }
        }
        Insn::VpsignbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::Sign, d, ea),
        Insn::VpsignwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::Sign, d, ea),
        Insn::VpsigndXvHvWv => sem_ea::vpint::<B, W32>(b, sem_ea::Iop::Sign, d, ea),
        Insn::VpsubbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::Sub, d, ea),
        Insn::VpsubwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::Sub, d, ea),
        Insn::VpsubdXvHvWv | Insn::VpsubdXvHvWvEvexvl => {
            if d.evex {
                sem_ea::eint(b, sem_ea::Iop::Sub, d, ea)
            } else {
                sem_ea::vpint::<B, W32>(b, sem_ea::Iop::Sub, d, ea)
            }
        }
        Insn::VpsubqXvHvWv | Insn::VpsubqXvHvWvEvexvl => {
            if d.evex {
                sem_ea::eint(b, sem_ea::Iop::Sub, d, ea)
            } else {
                sem_ea::vpint::<B, W64>(b, sem_ea::Iop::Sub, d, ea)
            }
        }
        Insn::VpaddbXvHvWv => sem_ea::vpint::<B, W8>(b, sem_ea::Iop::Add, d, ea),
        Insn::VpaddwXvHvWv => sem_ea::vpint::<B, W16>(b, sem_ea::Iop::Add, d, ea),
        Insn::VpmullwXvHvWvEvex | Insn::VpmullwXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::MulLo, d, ea)
        }
        Insn::VpsubusbXvHvWvEvex | Insn::VpsubusbXvHvWvEvexvl => {
            sem_ea::eintw::<B, W8>(b, sem_ea::Iop::SubSatU, d, ea)
        }
        Insn::VpsubuswXvHvWvEvex | Insn::VpsubuswXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::SubSatU, d, ea)
        }
        Insn::VpminubXvHvWvEvex | Insn::VpminubXvHvWvEvexvl => {
            sem_ea::eintw::<B, W8>(b, sem_ea::Iop::MinU, d, ea)
        }
        Insn::VpaddusbXvHvWvEvex | Insn::VpaddusbXvHvWvEvexvl => {
            sem_ea::eintw::<B, W8>(b, sem_ea::Iop::AddSatU, d, ea)
        }
        Insn::VpadduswXvHvWvEvex | Insn::VpadduswXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::AddSatU, d, ea)
        }
        Insn::VpmaxubXvHvWvEvex | Insn::VpmaxubXvHvWvEvexvl => {
            sem_ea::eintw::<B, W8>(b, sem_ea::Iop::MaxU, d, ea)
        }
        Insn::VpavgbXvHvWvEvex | Insn::VpavgbXvHvWvEvexvl => {
            sem_ea::eintw::<B, W8>(b, sem_ea::Iop::Avg, d, ea)
        }
        Insn::VpavgwXvHvWvEvex | Insn::VpavgwXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::Avg, d, ea)
        }
        Insn::VpmulhuwXvHvWvEvex | Insn::VpmulhuwXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::MulHiU, d, ea)
        }
        Insn::VpmulhwXvHvWvEvex | Insn::VpmulhwXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::MulHiS, d, ea)
        }
        Insn::VpsubsbXvHvWvEvex | Insn::VpsubsbXvHvWvEvexvl => {
            sem_ea::eintw::<B, W8>(b, sem_ea::Iop::SubSatS, d, ea)
        }
        Insn::VpsubswXvHvWvEvex | Insn::VpsubswXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::SubSatS, d, ea)
        }
        Insn::VpminswXvHvWvEvex | Insn::VpminswXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::MinS, d, ea)
        }
        Insn::VpaddsbXvHvWvEvex | Insn::VpaddsbXvHvWvEvexvl => {
            sem_ea::eintw::<B, W8>(b, sem_ea::Iop::AddSatS, d, ea)
        }
        Insn::VpaddswXvHvWvEvex | Insn::VpaddswXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::AddSatS, d, ea)
        }
        Insn::VpmaxswXvHvWvEvex | Insn::VpmaxswXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::MaxS, d, ea)
        }
        Insn::VpsubbXvHvWvEvex | Insn::VpsubbXvHvWvEvexvl => {
            sem_ea::eintw::<B, W8>(b, sem_ea::Iop::Sub, d, ea)
        }
        Insn::VpsubwXvHvWvEvex | Insn::VpsubwXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::Sub, d, ea)
        }
        Insn::VpaddbXvHvWvEvex | Insn::VpaddbXvHvWvEvexvl => {
            sem_ea::eintw::<B, W8>(b, sem_ea::Iop::Add, d, ea)
        }
        Insn::VpaddwXvHvWvEvex | Insn::VpaddwXvHvWvEvexvl => {
            sem_ea::eintw::<B, W16>(b, sem_ea::Iop::Add, d, ea)
        }
        Insn::VpadddXvHvWv | Insn::VpadddXvHvWvEvexvl => {
            if d.evex {
                sem_ea::eint(b, sem_ea::Iop::Add, d, ea)
            } else {
                sem_ea::vpint::<B, W32>(b, sem_ea::Iop::Add, d, ea)
            }
        }
        // EVEX 専用の FVM 項目（同名 VEX 変種が無いもの）。
        Insn::VpmullqXvHvWv | Insn::VpmullqXvHvWvEvexvl => {
            sem_ea::eint(b, sem_ea::Iop::MulLo, d, ea)
        }
        Insn::VpminsqXvHvWv | Insn::VpminsqXvHvWvEvexvl => {
            sem_ea::eint(b, sem_ea::Iop::MinS, d, ea)
        }
        Insn::VpminuqXvHvWv | Insn::VpminuqXvHvWvEvexvl => {
            sem_ea::eint(b, sem_ea::Iop::MinU, d, ea)
        }
        Insn::VpmaxsqXvHvWv | Insn::VpmaxsqXvHvWvEvexvl => {
            sem_ea::eint(b, sem_ea::Iop::MaxS, d, ea)
        }
        Insn::VpmaxuqXvHvWv | Insn::VpmaxuqXvHvWvEvexvl => {
            sem_ea::eint(b, sem_ea::Iop::MaxU, d, ea)
        }
        Insn::VpternlogdXvHvWvIb
        | Insn::VpternlogqXvHvWvIb
        | Insn::VpternlogdXvHvWvIbVl
        | Insn::VpternlogqXvHvWvIbVl => sem_ea::eternlog(b, d, ea),
        Insn::VpanddXvHvWv | Insn::VpandqXvHvWv | Insn::VpanddXvHvWvVl | Insn::VpandqXvHvWvVl => {
            sem_ea::elogic(b, sem_ea::Lop::And, d, ea)
        }
        Insn::VpandndXvHvWv
        | Insn::VpandnqXvHvWv
        | Insn::VpandndXvHvWvVl
        | Insn::VpandnqXvHvWvVl => sem_ea::elogic(b, sem_ea::Lop::Andn, d, ea),
        Insn::VpordXvHvWv | Insn::VporqXvHvWv | Insn::VpordXvHvWvVl | Insn::VporqXvHvWvVl => {
            sem_ea::elogic(b, sem_ea::Lop::Or, d, ea)
        }
        Insn::VpxordXvHvWv | Insn::VpxorqXvHvWv | Insn::VpxordXvHvWvVl | Insn::VpxorqXvHvWvVl => {
            sem_ea::elogic(b, sem_ea::Lop::Xor, d, ea)
        }
        Insn::VpabsqXvWv | Insn::VpabsqXvWvEvexvl => sem_ea::eabs(b, d, ea),
        Insn::VpsrlwXvHvWv => sem_ea::vpshift::<B, W16>(b, sem_ea::Psh::R, d, ea),
        Insn::VpsrldXvHvWv => sem_ea::vpshift::<B, W32>(b, sem_ea::Psh::R, d, ea),
        Insn::VpsrlqXvHvWv => sem_ea::vpshift::<B, W64>(b, sem_ea::Psh::R, d, ea),
        Insn::VpsrawXvHvWv => sem_ea::vpshift::<B, W16>(b, sem_ea::Psh::A, d, ea),
        Insn::VpsradXvHvWv => sem_ea::vpshift::<B, W32>(b, sem_ea::Psh::A, d, ea),
        Insn::VpsllwXvHvWv => sem_ea::vpshift::<B, W16>(b, sem_ea::Psh::L, d, ea),
        Insn::VpslldXvHvWv => sem_ea::vpshift::<B, W32>(b, sem_ea::Psh::L, d, ea),
        Insn::VpsllqXvHvWv => sem_ea::vpshift::<B, W64>(b, sem_ea::Psh::L, d, ea),
        Insn::VpsrlvwXvHvWvEvex | Insn::VpsrlvwXvHvWvEvexvl => {
            sem_ea::eshiftv::<B, W16>(b, sem_ea::Psh::R, d, ea)
        }
        Insn::VpsravwXvHvWvEvex | Insn::VpsravwXvHvWvEvexvl => {
            sem_ea::eshiftv::<B, W16>(b, sem_ea::Psh::A, d, ea)
        }
        Insn::VpsllvwXvHvWvEvex | Insn::VpsllvwXvHvWvEvexvl => {
            sem_ea::eshiftv::<B, W16>(b, sem_ea::Psh::L, d, ea)
        }
        Insn::VpsrlvdXvHvWvEvex | Insn::VpsrlvdXvHvWvEvexvl => {
            sem_ea::eshiftv::<B, W32>(b, sem_ea::Psh::R, d, ea)
        }
        Insn::VpsravdXvHvWvEvex | Insn::VpsravdXvHvWvEvexvl => {
            sem_ea::eshiftv::<B, W32>(b, sem_ea::Psh::A, d, ea)
        }
        Insn::VpsllvdXvHvWvEvex | Insn::VpsllvdXvHvWvEvexvl => {
            sem_ea::eshiftv::<B, W32>(b, sem_ea::Psh::L, d, ea)
        }
        Insn::VpsrlvqXvHvWvEvex | Insn::VpsrlvqXvHvWvEvexvl => {
            sem_ea::eshiftv::<B, W64>(b, sem_ea::Psh::R, d, ea)
        }
        Insn::VpsllvqXvHvWvEvex | Insn::VpsllvqXvHvWvEvexvl => {
            sem_ea::eshiftv::<B, W64>(b, sem_ea::Psh::L, d, ea)
        }
        Insn::VpsllvdXvHvWv => sem_ea::vpshiftv::<B, W32>(b, sem_ea::Psh::L, d, ea),
        Insn::VpsllvqXvHvWv => sem_ea::vpshiftv::<B, W64>(b, sem_ea::Psh::L, d, ea),
        Insn::VpsrlvdXvHvWv => sem_ea::vpshiftv::<B, W32>(b, sem_ea::Psh::R, d, ea),
        Insn::VpsrlvqXvHvWv => sem_ea::vpshiftv::<B, W64>(b, sem_ea::Psh::R, d, ea),
        Insn::VpsravdXvHvWv => sem_ea::vpshiftv::<B, W32>(b, sem_ea::Psh::A, d, ea),
        Insn::VpsrlwHvWvIb => sem_ea::vpshift_i::<B, W16>(b, sem_ea::Psh::R, d),
        Insn::VpsrldHvWvIb => sem_ea::vpshift_i::<B, W32>(b, sem_ea::Psh::R, d),
        Insn::VpsrlqHvWvIb => sem_ea::vpshift_i::<B, W64>(b, sem_ea::Psh::R, d),
        Insn::VpsrawHvWvIb => sem_ea::vpshift_i::<B, W16>(b, sem_ea::Psh::A, d),
        Insn::VpsradHvWvIb => sem_ea::vpshift_i::<B, W32>(b, sem_ea::Psh::A, d),
        Insn::VpsllwHvWvIb => sem_ea::vpshift_i::<B, W16>(b, sem_ea::Psh::L, d),
        Insn::VpslldHvWvIb => sem_ea::vpshift_i::<B, W32>(b, sem_ea::Psh::L, d),
        Insn::VpsllqHvWvIb => sem_ea::vpshift_i::<B, W64>(b, sem_ea::Psh::L, d),
        Insn::VpsrldqHvWvIb => sem_ea::vbyteshift(b, false, d),
        Insn::VpslldqHvWvIb => sem_ea::vbyteshift(b, true, d),
        // VEX のデータ移動（B1b-2）。整列形は非整列と同じ移動。
        Insn::VmovapsXvWv | Insn::VmovapdXvWv => sem_ea::vmov_x_w(b, d, ea),
        Insn::VmovapsWvXv | Insn::VmovapdWvXv => sem_ea::vmov_w_x(b, d, ea),
        Insn::VmovlpsXvHvWv | Insn::VmovlpdXvHvWv => sem_ea::vmovl_ld(b, d, ea),
        Insn::VmovlpsWvXv | Insn::VmovlpdWvXv => sem_ea::movl_st(b, d, ea),
        Insn::VmovhpsXvHvWv | Insn::VmovhpdXvHvWv => sem_ea::vmovh_ld(b, d, ea),
        Insn::VmovhpsWvXv | Insn::VmovhpdWvXv => sem_ea::movh_st(b, d, ea),
        Insn::VmovlhpsXvHvWv => sem_ea::vmovlhps(b, d, ea),
        Insn::VmovhlpsXvHvWv => sem_ea::vmovhlps(b, d, ea),
        Insn::VmovddupXvWv => sem_ea::vmovddup(b, d, ea),
        Insn::VmovsldupXvWv => sem_ea::vdupps(b, false, d, ea),
        Insn::VrsqrtpsXvWv => sem_ea::vrcp_rs(b, true, d, ea),
        Insn::VrcppsXvWv => sem_ea::vrcp_rs(b, false, d, ea),
        Insn::VrsqrtssXvHvWv => sem_ea::vrcp_rs_s(b, true, d, ea),
        Insn::VrcpssXvHvWv => sem_ea::vrcp_rs_s(b, false, d, ea),
        Insn::VmaskmovdquXvWv => sem_ea::maskmovdqu(b, d, ea, seg),
        Insn::VmovshdupXvWv => sem_ea::vdupps(b, true, d, ea),
        Insn::VmovmskpsGvWv => sem_ea::vmovmsk(b, 32, d, ea),
        Insn::VmovmskpdGvWv => sem_ea::vmovmsk(b, 64, d, ea),
        Insn::VpmovmskbGvWv => sem_ea::vmovmsk(b, 8, d, ea),
        Insn::VmovntpsWvXv | Insn::VmovntpdWvXv | Insn::VmovntdqWvXv => sem_ea::vmov_w_x(b, d, ea),
        Insn::VldmxcsrMd => sem_ea::ldmxcsr(b, ea),
        Insn::VstmxcsrMd => sem_ea::stmxcsr(b, ea),
        Insn::VmovdXvEv | Insn::VmovqXvEq | Insn::VmovdW1XvEv => sem_ea::vmovd_x_e(b, d, ea),
        Insn::VmovdXvEvEvex | Insn::VmovqXvEvEvex => sem_ea::vmovd_x_e(b, d, ea),
        Insn::VmovdEvXv | Insn::VmovqEqXv | Insn::VmovdW1EvXv => sem_ea::movd_e_x(b, d, ea),
        Insn::VmovdEvXvEvex | Insn::VmovqEvXvEvex => sem_ea::movd_e_x(b, d, ea),
        Insn::VmovqXvWv => sem_ea::vmovq_x_w(b, d, ea),
        Insn::VmovqWvXv => sem_ea::vmovq_w_x(b, d, ea),
        Insn::VlddquXvMv => sem_ea::vmov_x_w(b, d, ea),
        // VEX の比較（32 述語）。
        Insn::VcmppsKqHvWvIbEvex | Insn::VcmppsKqHvWvIbEvexVl => {
            sem_ea::evcmpf(b, 32, false, d, ea)
        }
        Insn::VcmppdKqHvWvIbEvex | Insn::VcmppdKqHvWvIbEvexVl => {
            sem_ea::evcmpf(b, 64, false, d, ea)
        }
        Insn::VcmpssKqHvWvIbEvex => sem_ea::evcmpf(b, 32, true, d, ea),
        Insn::VcmpsdKqHvWvIbEvex => sem_ea::evcmpf(b, 64, true, d, ea),
        Insn::VcmppsXvHvWvIb => sem_ea::vpfloat(b, sem_ea::Fop::Cmp(d.imm as u8), 32, d, ea),
        Insn::VcmppdXvHvWvIb => sem_ea::vpfloat(b, sem_ea::Fop::Cmp(d.imm as u8), 64, d, ea),
        Insn::VcmpssXvHvWvIb => sem_ea::vsfloat(b, sem_ea::Fop::Cmp(d.imm as u8), 32, d, ea),
        Insn::VcmpsdXvHvWvIb => sem_ea::vsfloat(b, sem_ea::Fop::Cmp(d.imm as u8), 64, d, ea),
        // VEX の乗算・絶対差分和（B1b-2）。
        Insn::VpmuludqXvHvWv => sem_ea::vpmuludq(b, d, ea),
        Insn::VpmuldqXvHvWv => sem_ea::vpmuldq(b, d, ea),
        Insn::VpmaddwdXvHvWv => sem_ea::vpmaddwd(b, d, ea),
        Insn::VpsadbwXvHvWv => sem_ea::vpsadbw(b, d, ea),
        // VEX の SSSE3 系・テスト系（B1b-2）。
        Insn::VphaddwXvHvWv => sem_ea::vphaddsub::<B, W16>(b, false, false, d, ea),
        Insn::VphadddXvHvWv => sem_ea::vphaddsub::<B, W32>(b, false, false, d, ea),
        Insn::VphaddswXvHvWv => sem_ea::vphaddsub::<B, W16>(b, false, true, d, ea),
        Insn::VphsubwXvHvWv => sem_ea::vphaddsub::<B, W16>(b, true, false, d, ea),
        Insn::VphsubdXvHvWv => sem_ea::vphaddsub::<B, W32>(b, true, false, d, ea),
        Insn::VphsubswXvHvWv => sem_ea::vphaddsub::<B, W16>(b, true, true, d, ea),
        Insn::VpmaddubswXvHvWv => sem_ea::vpmaddubsw(b, d, ea),
        Insn::VpmulhrswXvHvWv => sem_ea::vpmulhrsw(b, d, ea),
        Insn::VptestXvWv => sem_ea::vptest(b, d, ea),
        Insn::VtestpsXvWv => sem_ea::vtestf(b, d, 32, ea),
        Insn::VtestpdXvWv => sem_ea::vtestf(b, d, 64, ea),
        Insn::VpabsbXvWv => sem_ea::vpabs::<B, W8>(b, d, ea),
        Insn::VpabswXvWv => sem_ea::vpabs::<B, W16>(b, d, ea),
        Insn::VpabsdXvWv | Insn::VpabsdXvWvEvexvl => {
            if d.evex {
                sem_ea::eabs(b, d, ea)
            } else {
                sem_ea::vpabs::<B, W32>(b, d, ea)
            }
        }
        Insn::VphminposuwXvWv => sem_ea::vphminposuw(b, d, ea),
        // VCVT 系（パック変換）。
        Insn::Vcvtps2pdXvWv => sem_ea::vcvtp(b, sem_ea::CvtK::Ps2Pd, d, ea),
        Insn::Vcvtpd2psXvWv => sem_ea::vcvtp(b, sem_ea::CvtK::Pd2Ps, d, ea),
        Insn::Vcvtdq2psXvWv => sem_ea::vcvtp(b, sem_ea::CvtK::Dq2Ps, d, ea),
        Insn::Vcvtps2dqXvWv => sem_ea::vcvtp(b, sem_ea::CvtK::Ps2Dq, d, ea),
        Insn::Vcvttps2dqXvWv => sem_ea::vcvtp(b, sem_ea::CvtK::TPs2Dq, d, ea),
        Insn::Vcvtpd2dqXvWv => sem_ea::vcvtp(b, sem_ea::CvtK::Pd2Dq, d, ea),
        Insn::Vcvttpd2dqXvWv => sem_ea::vcvtp(b, sem_ea::CvtK::TPd2Dq, d, ea),
        Insn::Vcvtdq2pdXvWvEvex => sem_ea::ecvtdq2pd(b, d, ea),
        Insn::Vcvtdq2pdXvWv => sem_ea::vcvtp(b, sem_ea::CvtK::Dq2Pd, d, ea),
        // VCVT 系（スカラ・GPR 変換）。
        Insn::Vcvtss2sdXvHvWv => sem_ea::vcvtsf(b, true, d, ea),
        Insn::Vcvtsd2ssXvHvWv => sem_ea::vcvtsf(b, false, d, ea),
        Insn::Vcvtsi2ssXvHvEv => sem_ea::vcvtsi(b, 32, d, ea),
        Insn::Vcvtsi2sdXvHvEv => sem_ea::vcvtsi(b, 64, d, ea),
        Insn::Vcvttss2siGvWv => sem_ea::cvtf2i(b, 32, true, d, ea, reg),
        Insn::Vcvttsd2siGvWv => sem_ea::cvtf2i(b, 64, true, d, ea, reg),
        Insn::Vcvtss2siGvWv => sem_ea::cvtf2i(b, 32, false, d, ea, reg),
        Insn::Vcvtsd2siGvWv => sem_ea::cvtf2i(b, 64, false, d, ea, reg),
        // レガシー xmm 形の 5B/E6（マップ駆動に移行）。
        Insn::Cvtdq2psXvWv => sem_ea::pcvtp(b, sem_ea::CvtK::Dq2Ps, d, ea),
        Insn::Cvtps2dqXvWv => sem_ea::pcvtp(b, sem_ea::CvtK::Ps2Dq, d, ea),
        Insn::Cvttps2dqXvWv => sem_ea::pcvtp(b, sem_ea::CvtK::TPs2Dq, d, ea),
        Insn::Cvtpd2dqXvWv => sem_ea::pcvtp(b, sem_ea::CvtK::Pd2Dq, d, ea),
        Insn::Cvttpd2dqXvWv => sem_ea::pcvtp(b, sem_ea::CvtK::TPd2Dq, d, ea),
        Insn::Cvtdq2pdXvWv => sem_ea::pcvtp(b, sem_ea::CvtK::Dq2Pd, d, ea),
        // VEX シャッフル・アンパック・パック。
        Insn::VshufpsXvHvWvIb => sem_ea::vshufp(b, false, d.imm as u8, d, ea),
        Insn::VshufpdXvHvWvIb => sem_ea::vshufp(b, true, d.imm as u8, d, ea),
        Insn::VpshufdXvWvIb => sem_ea::vpshuf(b, 0, d.imm as u8, d, ea),
        Insn::VpshufhwXvWvIb => sem_ea::vpshuf(b, 1, d.imm as u8, d, ea),
        Insn::VpshuflwXvWvIb => sem_ea::vpshuf(b, 2, d.imm as u8, d, ea),
        Insn::KtestbKqKq => sem_ea::ektest(b, false, 8, d),
        Insn::KtestwKqKq => sem_ea::ektest(b, false, 16, d),
        Insn::KtestdKqKq => sem_ea::ektest(b, false, 32, d),
        Insn::KtestqKqKq => sem_ea::ektest(b, false, 64, d),
        Insn::KortestbKqKq => sem_ea::ektest(b, true, 8, d),
        Insn::KortestwKqKq => sem_ea::ektest(b, true, 16, d),
        Insn::KortestdKqKq => sem_ea::ektest(b, true, 32, d),
        Insn::KortestqKqKq => sem_ea::ektest(b, true, 64, d),
        Insn::VpmovwbWvXvEvex | Insn::VpmovwbWvXvEvexvl => sem_ea::edownc::<B, W16, W8>(b, d, ea),
        Insn::VpmovdbWvXvEvex | Insn::VpmovdbWvXvEvexvl => sem_ea::edownc::<B, W32, W8>(b, d, ea),
        Insn::VpmovqbWvXvEvex | Insn::VpmovqbWvXvEvexvl => sem_ea::edownc::<B, W64, W8>(b, d, ea),
        Insn::VpmovdwWvXvEvex | Insn::VpmovdwWvXvEvexvl => sem_ea::edownc::<B, W32, W16>(b, d, ea),
        Insn::VpmovqwWvXvEvex | Insn::VpmovqwWvXvEvexvl => sem_ea::edownc::<B, W64, W16>(b, d, ea),
        Insn::VpmovqdWvXvEvex | Insn::VpmovqdWvXvEvexvl => sem_ea::edownc::<B, W64, W32>(b, d, ea),
        Insn::VpshldwXvHvWvIb | Insn::VpshldwXvHvWvIbVl => {
            sem_ea::eshld::<B, W16>(b, true, Some(d.imm as u8), d, ea)
        }
        Insn::VpshlddXvHvWvIb | Insn::VpshlddXvHvWvIbVl => {
            sem_ea::eshld::<B, W32>(b, true, Some(d.imm as u8), d, ea)
        }
        Insn::VpshldqXvHvWvIb | Insn::VpshldqXvHvWvIbVl => {
            sem_ea::eshld::<B, W64>(b, true, Some(d.imm as u8), d, ea)
        }
        Insn::VpshrdwXvHvWvIb | Insn::VpshrdwXvHvWvIbVl => {
            sem_ea::eshld::<B, W16>(b, false, Some(d.imm as u8), d, ea)
        }
        Insn::VpshrddXvHvWvIb | Insn::VpshrddXvHvWvIbVl => {
            sem_ea::eshld::<B, W32>(b, false, Some(d.imm as u8), d, ea)
        }
        Insn::VpshrdqXvHvWvIb | Insn::VpshrdqXvHvWvIbVl => {
            sem_ea::eshld::<B, W64>(b, false, Some(d.imm as u8), d, ea)
        }
        Insn::VpshldvwXvHvWvEvex | Insn::VpshldvwXvHvWvEvexvl => {
            sem_ea::eshld::<B, W16>(b, true, None, d, ea)
        }
        Insn::VpshldvdXvHvWvEvex | Insn::VpshldvdXvHvWvEvexvl => {
            sem_ea::eshld::<B, W32>(b, true, None, d, ea)
        }
        Insn::VpshldvqXvHvWvEvex | Insn::VpshldvqXvHvWvEvexvl => {
            sem_ea::eshld::<B, W64>(b, true, None, d, ea)
        }
        Insn::VpshrdvwXvHvWvEvex | Insn::VpshrdvwXvHvWvEvexvl => {
            sem_ea::eshld::<B, W16>(b, false, None, d, ea)
        }
        Insn::VpshrdvdXvHvWvEvex | Insn::VpshrdvdXvHvWvEvexvl => {
            sem_ea::eshld::<B, W32>(b, false, None, d, ea)
        }
        Insn::VpshrdvqXvHvWvEvex | Insn::VpshrdvqXvHvWvEvexvl => {
            sem_ea::eshld::<B, W64>(b, false, None, d, ea)
        }
        Insn::VpblendmbXvHvWvEvex | Insn::VpblendmbXvHvWvEvexvl => {
            sem_ea::eblendm::<B, W8>(b, d, ea)
        }
        Insn::VpblendmwXvHvWvEvex | Insn::VpblendmwXvHvWvEvexvl => {
            sem_ea::eblendm::<B, W16>(b, d, ea)
        }
        Insn::VpblendmdXvHvWvEvex | Insn::VpblendmdXvHvWvEvexvl => {
            sem_ea::eblendm::<B, W32>(b, d, ea)
        }
        Insn::VpblendmqXvHvWvEvex | Insn::VpblendmqXvHvWvEvexvl => {
            sem_ea::eblendm::<B, W64>(b, d, ea)
        }
        Insn::VproldHvWvIbEvex | Insn::VproldHvWvIbEvexVl => {
            sem_ea::erot::<B, W32>(b, true, Some(d.imm as u8), d, ea)
        }
        Insn::VprolqHvWvIbEvex | Insn::VprolqHvWvIbEvexVl => {
            sem_ea::erot::<B, W64>(b, true, Some(d.imm as u8), d, ea)
        }
        Insn::VprordHvWvIbEvex | Insn::VprordHvWvIbEvexVl => {
            sem_ea::erot::<B, W32>(b, false, Some(d.imm as u8), d, ea)
        }
        Insn::VprorqHvWvIbEvex | Insn::VprorqHvWvIbEvexVl => {
            sem_ea::erot::<B, W64>(b, false, Some(d.imm as u8), d, ea)
        }
        Insn::VprolvdXvHvWvEvex | Insn::VprolvdXvHvWvEvexvl => {
            sem_ea::erot::<B, W32>(b, true, None, d, ea)
        }
        Insn::VprolvqXvHvWvEvex | Insn::VprolvqXvHvWvEvexvl => {
            sem_ea::erot::<B, W64>(b, true, None, d, ea)
        }
        Insn::VprorvdXvHvWvEvex | Insn::VprorvdXvHvWvEvexvl => {
            sem_ea::erot::<B, W32>(b, false, None, d, ea)
        }
        Insn::VprorvqXvHvWvEvex | Insn::VprorvqXvHvWvEvexvl => {
            sem_ea::erot::<B, W64>(b, false, None, d, ea)
        }
        Insn::VpermdXvHvWvEvex | Insn::VpermdXvHvWvEvexvl => sem_ea::eperm::<B, W32>(b, d, ea),
        Insn::VpermqXvHvWvEvex | Insn::VpermqXvHvWvEvexvl => sem_ea::eperm::<B, W64>(b, d, ea),
        Insn::Vpermi2dXvHvWvEvex
        | Insn::Vpermi2dXvHvWvEvexvl
        | Insn::Vpermi2psXvHvWvEvex
        | Insn::Vpermi2psXvHvWvEvexvl => sem_ea::eperm2::<B, W32>(b, false, d, ea),
        Insn::Vpermi2qXvHvWvEvex
        | Insn::Vpermi2qXvHvWvEvexvl
        | Insn::Vpermi2pdXvHvWvEvex
        | Insn::Vpermi2pdXvHvWvEvexvl => sem_ea::eperm2::<B, W64>(b, false, d, ea),
        Insn::Vpermt2dXvHvWvEvex
        | Insn::Vpermt2dXvHvWvEvexvl
        | Insn::Vpermt2psXvHvWvEvex
        | Insn::Vpermt2psXvHvWvEvexvl => sem_ea::eperm2::<B, W32>(b, true, d, ea),
        Insn::Vpermt2qXvHvWvEvex
        | Insn::Vpermt2qXvHvWvEvexvl
        | Insn::Vpermt2pdXvHvWvEvex
        | Insn::Vpermt2pdXvHvWvEvexvl => sem_ea::eperm2::<B, W64>(b, true, d, ea),
        Insn::Vpermi2wXvHvWvEvex | Insn::Vpermi2wXvHvWvEvexvl => {
            sem_ea::eperm2::<B, W16>(b, false, d, ea)
        }
        Insn::Vpermi2bXvHvWvEvex | Insn::Vpermi2bXvHvWvEvexvl => {
            sem_ea::eperm2::<B, W8>(b, false, d, ea)
        }
        Insn::Vpermt2wXvHvWvEvex | Insn::Vpermt2wXvHvWvEvexvl => {
            sem_ea::eperm2::<B, W16>(b, true, d, ea)
        }
        Insn::Vpermt2bXvHvWvEvex | Insn::Vpermt2bXvHvWvEvexvl => {
            sem_ea::eperm2::<B, W8>(b, true, d, ea)
        }
        Insn::VpermwXvHvWvEvex | Insn::VpermwXvHvWvEvexvl => sem_ea::eperm::<B, W16>(b, d, ea),
        Insn::VpermbXvHvWvEvex | Insn::VpermbXvHvWvEvexvl => sem_ea::eperm::<B, W8>(b, d, ea),
        Insn::VpshufbXvHvWvEvex | Insn::VpshufbXvHvWvEvexvl => sem_ea::eshufb(b, d, ea),
        Insn::VpshufbXvHvWv => sem_ea::vpshufb(b, d, ea),
        Insn::VunpcklpsXvHvWv => sem_ea::vpunpck(b, 32, false, d, ea),
        Insn::VunpckhpsXvHvWv => sem_ea::vpunpck(b, 32, true, d, ea),
        Insn::VunpcklpdXvHvWv => sem_ea::vpunpck(b, 64, false, d, ea),
        Insn::VunpckhpdXvHvWv => sem_ea::vpunpck(b, 64, true, d, ea),
        Insn::VpunpcklbwXvHvWv => sem_ea::vpunpck(b, 8, false, d, ea),
        Insn::VpunpcklwdXvHvWv => sem_ea::vpunpck(b, 16, false, d, ea),
        Insn::VpunpckldqXvHvWv => sem_ea::vpunpck(b, 32, false, d, ea),
        Insn::VpunpcklqdqXvHvWv => sem_ea::vpunpck(b, 64, false, d, ea),
        Insn::VpunpckhbwXvHvWv => sem_ea::vpunpck(b, 8, true, d, ea),
        Insn::VpunpckhwdXvHvWv => sem_ea::vpunpck(b, 16, true, d, ea),
        Insn::VpunpckhdqXvHvWv => sem_ea::vpunpck(b, 32, true, d, ea),
        Insn::VpunpckhqdqXvHvWv => sem_ea::vpunpck(b, 64, true, d, ea),
        Insn::VpacksswbXvHvWv => sem_ea::vpack::<B, W16>(b, false, d, ea),
        Insn::VpackssdwXvHvWv => sem_ea::vpack::<B, W32>(b, false, d, ea),
        Insn::VpackuswbXvHvWv => sem_ea::vpack::<B, W16>(b, true, d, ea),
        Insn::VpackusdwXvHvWv => sem_ea::vpack::<B, W32>(b, true, d, ea),
        // B1b-4a: blend・dpp・round・extend・insert/extract・permute・broadcast。
        Insn::VblendpsXvHvWvIb => sem_ea::vblendp(b, 32, d.imm as u8, d, ea),
        Insn::VblendpdXvHvWvIb => sem_ea::vblendp(b, 64, d.imm as u8, d, ea),
        Insn::VpblendwXvHvWvIb => sem_ea::vblendp(b, 16, d.imm as u8, d, ea),
        Insn::VpblenddXvHvWvIb => sem_ea::vpblendd(b, d.imm as u8, d, ea),
        Insn::VpclmulqdqXvHvWvIb => sem_ea::vpclmulqdq(b, d.imm as u8, d, ea),
        Insn::Vpmadd52luqXvHvWv => sem_ea::vpmadd52(b, false, d, ea),
        Insn::Vpmadd52huqXvHvWv => sem_ea::vpmadd52(b, true, d, ea),
        Insn::VpdpbuudXvHvWv => sem_ea::vpdp(b, 8, false, false, false, d, ea),
        Insn::VpdpbusdXvHvWv => sem_ea::vpdp(b, 8, false, true, false, d, ea),
        Insn::VpdpbsudXvHvWv => sem_ea::vpdp(b, 8, true, false, false, d, ea),
        Insn::VpdpbssdXvHvWv => sem_ea::vpdp(b, 8, true, true, false, d, ea),
        Insn::VpdpbuudsXvHvWv => sem_ea::vpdp(b, 8, false, false, true, d, ea),
        Insn::VpdpbusdsXvHvWv => sem_ea::vpdp(b, 8, false, true, true, d, ea),
        Insn::VpdpbsudsXvHvWv => sem_ea::vpdp(b, 8, true, false, true, d, ea),
        Insn::VpdpbssdsXvHvWv => sem_ea::vpdp(b, 8, true, true, true, d, ea),
        Insn::VpdpwuudXvHvWv => sem_ea::vpdp(b, 16, false, false, false, d, ea),
        Insn::VpdpwusdXvHvWv => sem_ea::vpdp(b, 16, false, true, false, d, ea),
        Insn::VpdpwsudXvHvWv => sem_ea::vpdp(b, 16, true, false, false, d, ea),
        Insn::VpdpwssdXvHvWv => sem_ea::vpdp(b, 16, true, true, false, d, ea),
        Insn::VpdpwuudsXvHvWv => sem_ea::vpdp(b, 16, false, false, true, d, ea),
        Insn::VpdpwusdsXvHvWv => sem_ea::vpdp(b, 16, false, true, true, d, ea),
        Insn::VpdpwsudsXvHvWv => sem_ea::vpdp(b, 16, true, false, true, d, ea),
        Insn::VpdpwssdsXvHvWv => sem_ea::vpdp(b, 16, true, true, true, d, ea),
        Insn::VaesencXvHvWv => sem_ea::vaesround(b, 0, d, ea),
        Insn::VaesenclastXvHvWv => sem_ea::vaesround(b, 1, d, ea),
        Insn::VaesdecXvHvWv => sem_ea::vaesround(b, 2, d, ea),
        Insn::VaesdeclastXvHvWv => sem_ea::vaesround(b, 3, d, ea),
        Insn::VaesimcXvWv => sem_ea::vaesimc(b, d, ea),
        Insn::Vgf2p8mulbXvHvWv => sem_ea::vgf2p8mulb(b, d, ea),
        Insn::Vgf2p8affineqbXvHvWvIb => sem_ea::vgf2p8affine(b, false, d.imm as u8, d, ea),
        Insn::Vgf2p8affineinvqbXvHvWvIb => sem_ea::vgf2p8affine(b, true, d.imm as u8, d, ea),
        Insn::VaeskeygenassistXvWvIb => sem_ea::vaeskeygenassist(b, d.imm as u8, d, ea),
        Insn::VblendvpsXvHvWvIb => sem_ea::vblendv(b, 32, d, ea),
        Insn::VblendvpdXvHvWvIb => sem_ea::vblendv(b, 64, d, ea),
        Insn::VpblendvbXvHvWvIb => sem_ea::vblendv(b, 8, d, ea),
        Insn::VdppsXvHvWvIb => sem_ea::vdpp(b, 32, d.imm as u8, d, ea),
        Insn::VdppdXvHvWvIb => sem_ea::vdpp(b, 64, d.imm as u8, d, ea),
        Insn::VmpsadbwXvHvWvIb => sem_ea::vmpsadbw(b, d.imm as u8, d, ea),
        Insn::VpalignrXvHvWvIb => sem_ea::vpalignr(b, d.imm as u8, d, ea),
        Insn::VroundpsXvWvIb => sem_ea::vroundp(b, 32, d.imm as u8, d, ea),
        Insn::VroundpdXvWvIb => sem_ea::vroundp(b, 64, d.imm as u8, d, ea),
        Insn::VroundssXvHvWvIb => sem_ea::vrounds(b, 32, d.imm as u8, d, ea),
        Insn::VroundsdXvHvWvIb => sem_ea::vrounds(b, 64, d.imm as u8, d, ea),
        Insn::VinsertpsXvHvWvIb => sem_ea::vinsertps(b, d.imm as u8, d, ea),
        Insn::VpinsrbXvHvEbIb => sem_ea::vpinsrx(b, 8, d.imm as u8, d, ea),
        Insn::VpinsrwXvHvEwIb => sem_ea::vpinsrx(b, 16, d.imm as u8, d, ea),
        Insn::VpinsrdXvHvEvIb => {
            sem_ea::vpinsrx(b, if d.rex & 8 != 0 { 64 } else { 32 }, d.imm as u8, d, ea)
        }
        Insn::VpinsrqXvHvEqIb => sem_ea::vpinsrx(b, 64, d.imm as u8, d, ea),
        Insn::VpinsrdW1XvHvEvIb => sem_ea::vpinsrx(b, 32, d.imm as u8, d, ea),
        Insn::VpextrbEbXvIb => sem_ea::pextrx(b, 8, d.imm as u8, d, ea),
        Insn::VpextrwEwXvIb => sem_ea::pextrx(b, 16, d.imm as u8, d, ea),
        Insn::VpextrwGvWvIb => sem_ea::pextrw(b, d.imm as u8, d, ea, reg),
        Insn::VpextrdEvXvIb => {
            sem_ea::pextrx(b, if d.rex & 8 != 0 { 64 } else { 32 }, d.imm as u8, d, ea)
        }
        Insn::VpextrdW1EvXvIb => sem_ea::pextrx(b, 32, d.imm as u8, d, ea),
        Insn::VpextrqEqXvIb => sem_ea::pextrx(b, 64, d.imm as u8, d, ea),
        Insn::VextractpsEdXvIb => sem_ea::pextrx(b, 32, d.imm as u8, d, ea),
        Insn::VpmovsxbwXvWv => sem_ea::vpmovx(b, 8, 16, true, d, ea),
        Insn::VpmovsxbdXvWv => sem_ea::vpmovx(b, 8, 32, true, d, ea),
        Insn::VpmovsxbqXvWv => sem_ea::vpmovx(b, 8, 64, true, d, ea),
        Insn::VpmovsxwdXvWv => sem_ea::vpmovx(b, 16, 32, true, d, ea),
        Insn::VpmovsxwqXvWv => sem_ea::vpmovx(b, 16, 64, true, d, ea),
        Insn::VpmovsxdqXvWv => sem_ea::vpmovx(b, 32, 64, true, d, ea),
        Insn::VpmovzxbwXvWv => sem_ea::vpmovx(b, 8, 16, false, d, ea),
        Insn::VpmovzxbdXvWv => sem_ea::vpmovx(b, 8, 32, false, d, ea),
        Insn::VpmovzxbqXvWv => sem_ea::vpmovx(b, 8, 64, false, d, ea),
        Insn::VpmovzxwdXvWv => sem_ea::vpmovx(b, 16, 32, false, d, ea),
        Insn::VpmovzxwqXvWv => sem_ea::vpmovx(b, 16, 64, false, d, ea),
        Insn::VpmovzxdqXvWv => sem_ea::vpmovx(b, 32, 64, false, d, ea),
        Insn::VmovntdqaXvWv => sem_ea::vmovntdqa(b, d, ea),
        Insn::VpermilpsXvWvIb => sem_ea::vpermilp_i(b, 32, d.imm as u8, d, ea),
        Insn::VpermilpdXvWvIb => sem_ea::vpermilp_i(b, 64, d.imm as u8, d, ea),
        Insn::VpermilpsXvHvWv => sem_ea::vpermilp_v(b, 32, d, ea),
        Insn::VpermilpdXvHvWv => sem_ea::vpermilp_v(b, 64, d, ea),
        Insn::Vpermil2psXvHvWvIv => sem_ea::vpermil2(b, 32, d, ea),
        Insn::Vpermil2pdXvHvWvIv => sem_ea::vpermil2(b, 64, d, ea),
        Insn::Vperm2f128XvHvWvIb => sem_ea::vperm2x128(b, d.imm as u8, d, ea),
        Insn::Vperm2i128XvHvWvIb => sem_ea::vperm2x128(b, d.imm as u8, d, ea),
        Insn::VpermpsXvHvWv => sem_ea::vpermd(b, d, ea),
        Insn::VpermdXvHvWv => sem_ea::vpermd(b, d, ea),
        Insn::VpermqXvWvIb | Insn::VpermpdXvWvIb => sem_ea::vpermq(b, d.imm as u8, d, ea),
        Insn::Vinsertf128XvHvWvIb => sem_ea::vinsertx128(b, d.imm as u8, d, ea),
        Insn::Vinserti128XvHvWvIb => sem_ea::vinsertx128(b, d.imm as u8, d, ea),
        Insn::VpmovzxbwXvWvEvex | Insn::VpmovzxbwXvWvEvexVl => {
            sem_ea::epmovx::<B, W8, W16>(b, false, d, ea)
        }
        Insn::VpmovsxbwXvWvEvex | Insn::VpmovsxbwXvWvEvexVl => {
            sem_ea::epmovx::<B, W8, W16>(b, true, d, ea)
        }
        Insn::VpmovzxbdXvWvEvex | Insn::VpmovzxbdXvWvEvexVl => {
            sem_ea::epmovx::<B, W8, W32>(b, false, d, ea)
        }
        Insn::VpmovsxbdXvWvEvex | Insn::VpmovsxbdXvWvEvexVl => {
            sem_ea::epmovx::<B, W8, W32>(b, true, d, ea)
        }
        Insn::VpmovzxbqXvWvEvex | Insn::VpmovzxbqXvWvEvexVl => {
            sem_ea::epmovx::<B, W8, W64>(b, false, d, ea)
        }
        Insn::VpmovsxbqXvWvEvex | Insn::VpmovsxbqXvWvEvexVl => {
            sem_ea::epmovx::<B, W8, W64>(b, true, d, ea)
        }
        Insn::VpmovzxwdXvWvEvex | Insn::VpmovzxwdXvWvEvexVl => {
            sem_ea::epmovx::<B, W16, W32>(b, false, d, ea)
        }
        Insn::VpmovsxwdXvWvEvex | Insn::VpmovsxwdXvWvEvexVl => {
            sem_ea::epmovx::<B, W16, W32>(b, true, d, ea)
        }
        Insn::VpmovzxwqXvWvEvex | Insn::VpmovzxwqXvWvEvexVl => {
            sem_ea::epmovx::<B, W16, W64>(b, false, d, ea)
        }
        Insn::VpmovsxwqXvWvEvex | Insn::VpmovsxwqXvWvEvexVl => {
            sem_ea::epmovx::<B, W16, W64>(b, true, d, ea)
        }
        Insn::VpmovzxdqXvWvEvex | Insn::VpmovzxdqXvWvEvexVl => {
            sem_ea::epmovx::<B, W32, W64>(b, false, d, ea)
        }
        Insn::VpmovsxdqXvWvEvex | Insn::VpmovsxdqXvWvEvexVl => {
            sem_ea::epmovx::<B, W32, W64>(b, true, d, ea)
        }
        Insn::Vpmovm2bXvKq | Insn::Vpmovm2bXvKqVl => sem_ea::epmovm2::<B, W8>(b, d),
        Insn::Vpmovm2wXvKq | Insn::Vpmovm2wXvKqVl => sem_ea::epmovm2::<B, W16>(b, d),
        Insn::Vpmovm2dXvKq | Insn::Vpmovm2dXvKqVl => sem_ea::epmovm2::<B, W32>(b, d),
        Insn::Vpmovm2qXvKq | Insn::Vpmovm2qXvKqVl => sem_ea::epmovm2::<B, W64>(b, d),
        Insn::Vpmovb2mXvKq | Insn::Vpmovb2mXvKqVl => sem_ea::epmov2m::<B, W8>(b, d, ea),
        Insn::Vpmovw2mXvKq | Insn::Vpmovw2mXvKqVl => sem_ea::epmov2m::<B, W16>(b, d, ea),
        Insn::Vpmovd2mXvKq | Insn::Vpmovd2mXvKqVl => sem_ea::epmov2m::<B, W32>(b, d, ea),
        Insn::Vpmovq2mXvKq | Insn::Vpmovq2mXvKqVl => sem_ea::epmov2m::<B, W64>(b, d, ea),
        Insn::KshiftrbKqKqIb => sem_ea::ekshift(b, true, 1, d),
        Insn::KshiftrwKqKqIb => sem_ea::ekshift(b, true, 2, d),
        Insn::KshiftrdKqKqIb => sem_ea::ekshift(b, true, 4, d),
        Insn::KshiftrqKqKqIb => sem_ea::ekshift(b, true, 8, d),
        Insn::KshiftlbKqKqIb => sem_ea::ekshift(b, false, 1, d),
        Insn::KshiftlwKqKqIb => sem_ea::ekshift(b, false, 2, d),
        Insn::KshiftldKqKqIb => sem_ea::ekshift(b, false, 4, d),
        Insn::KshiftlqKqKqIb => sem_ea::ekshift(b, false, 8, d),
        Insn::KandwKqKqKq => sem_ea::eklogic(b, 0, 2, d),
        Insn::KandbKqKqKq => sem_ea::eklogic(b, 0, 1, d),
        Insn::KandqKqKqKq => sem_ea::eklogic(b, 0, 8, d),
        Insn::KanddKqKqKq => sem_ea::eklogic(b, 0, 4, d),
        Insn::KandnwKqKqKq => sem_ea::eklogic(b, 1, 2, d),
        Insn::KandnbKqKqKq => sem_ea::eklogic(b, 1, 1, d),
        Insn::KandnqKqKqKq => sem_ea::eklogic(b, 1, 8, d),
        Insn::KandndKqKqKq => sem_ea::eklogic(b, 1, 4, d),
        Insn::KorwKqKqKq => sem_ea::eklogic(b, 2, 2, d),
        Insn::KorbKqKqKq => sem_ea::eklogic(b, 2, 1, d),
        Insn::KorqKqKqKq => sem_ea::eklogic(b, 2, 8, d),
        Insn::KordKqKqKq => sem_ea::eklogic(b, 2, 4, d),
        Insn::KxnorwKqKqKq => sem_ea::eklogic(b, 3, 2, d),
        Insn::KxnorbKqKqKq => sem_ea::eklogic(b, 3, 1, d),
        Insn::KxnorqKqKqKq => sem_ea::eklogic(b, 3, 8, d),
        Insn::KxnordKqKqKq => sem_ea::eklogic(b, 3, 4, d),
        Insn::KxorwKqKqKq => sem_ea::eklogic(b, 4, 2, d),
        Insn::KxorbKqKqKq => sem_ea::eklogic(b, 4, 1, d),
        Insn::KxorqKqKqKq => sem_ea::eklogic(b, 4, 8, d),
        Insn::KxordKqKqKq => sem_ea::eklogic(b, 4, 4, d),
        Insn::KaddwKqKqKq => sem_ea::eklogic(b, 5, 2, d),
        Insn::KaddbKqKqKq => sem_ea::eklogic(b, 5, 1, d),
        Insn::KaddqKqKqKq => sem_ea::eklogic(b, 5, 8, d),
        Insn::KadddKqKqKq => sem_ea::eklogic(b, 5, 4, d),
        Insn::KnotwKqKq => sem_ea::eknot(b, 2, d),
        Insn::KnotbKqKq => sem_ea::eknot(b, 1, d),
        Insn::KnotqKqKq => sem_ea::eknot(b, 8, d),
        Insn::KnotdKqKq => sem_ea::eknot(b, 4, d),
        Insn::KunpckbwKqKqKq => sem_ea::ekunpck(b, 1, d),
        Insn::KunpckwdKqKqKq => sem_ea::ekunpck(b, 2, d),
        Insn::KunpckdqKqKqKq => sem_ea::ekunpck(b, 4, d),
        Insn::KmovbKqWv => sem_ea::ekmov_ld(b, 1, false, d, ea),
        Insn::KmovwKqWv => sem_ea::ekmov_ld(b, 2, false, d, ea),
        Insn::KmovdKqWv => sem_ea::ekmov_ld(b, 4, false, d, ea),
        Insn::KmovqKqWv => sem_ea::ekmov_ld(b, 8, false, d, ea),
        Insn::KmovbWvKq => sem_ea::ekmov_st(b, 1, false, d, ea),
        Insn::KmovwWvKq => sem_ea::ekmov_st(b, 2, false, d, ea),
        Insn::KmovdWvKq => sem_ea::ekmov_st(b, 4, false, d, ea),
        Insn::KmovqWvKq => sem_ea::ekmov_st(b, 8, false, d, ea),
        Insn::KmovbKqRv => sem_ea::ekmov_ld(b, 1, true, d, ea),
        Insn::KmovwKqRv => sem_ea::ekmov_ld(b, 2, true, d, ea),
        Insn::KmovdKqRv => sem_ea::ekmov_ld(b, 4, true, d, ea),
        Insn::KmovqKqRv => sem_ea::ekmov_ld(b, 8, true, d, ea),
        Insn::KmovbRvKq => sem_ea::ekmov_st(b, 1, true, d, ea),
        Insn::KmovwRvKq => sem_ea::ekmov_st(b, 2, true, d, ea),
        Insn::KmovdRvKq => sem_ea::ekmov_st(b, 4, true, d, ea),
        Insn::KmovqRvKq => sem_ea::ekmov_st(b, 8, true, d, ea),
        Insn::VptestmbKqHvWv | Insn::VptestmbKqHvWvVl => sem_ea::evtestm::<B, W8>(b, false, d, ea),
        Insn::VptestnmbKqHvWv | Insn::VptestnmbKqHvWvVl => sem_ea::evtestm::<B, W8>(b, true, d, ea),
        Insn::VptestmwKqHvWv | Insn::VptestmwKqHvWvVl => sem_ea::evtestm::<B, W16>(b, false, d, ea),
        Insn::VptestnmwKqHvWv | Insn::VptestnmwKqHvWvVl => {
            sem_ea::evtestm::<B, W16>(b, true, d, ea)
        }
        Insn::VptestmdKqHvWv | Insn::VptestmdKqHvWvVl => sem_ea::evtestm::<B, W32>(b, false, d, ea),
        Insn::VptestnmdKqHvWv | Insn::VptestnmdKqHvWvVl => {
            sem_ea::evtestm::<B, W32>(b, true, d, ea)
        }
        Insn::VptestmqKqHvWv | Insn::VptestmqKqHvWvVl => sem_ea::evtestm::<B, W64>(b, false, d, ea),
        Insn::VptestnmqKqHvWv | Insn::VptestnmqKqHvWvVl => {
            sem_ea::evtestm::<B, W64>(b, true, d, ea)
        }
        Insn::VpcmpeqbKqHvWv | Insn::VpcmpeqbKqHvWvVl => sem_ea::evcmp_fix::<B, W8>(b, 0, d, ea),
        Insn::VpcmpeqwKqHvWv | Insn::VpcmpeqwKqHvWvVl => sem_ea::evcmp_fix::<B, W16>(b, 0, d, ea),
        Insn::VpcmpeqdKqHvWv | Insn::VpcmpeqdKqHvWvVl => sem_ea::evcmp_fix::<B, W32>(b, 0, d, ea),
        Insn::VpcmpeqqKqHvWv | Insn::VpcmpeqqKqHvWvVl => sem_ea::evcmp_fix::<B, W64>(b, 0, d, ea),
        Insn::VpcmpgtbKqHvWv | Insn::VpcmpgtbKqHvWvVl => sem_ea::evcmp_fix::<B, W8>(b, 6, d, ea),
        Insn::VpcmpgtwKqHvWv | Insn::VpcmpgtwKqHvWvVl => sem_ea::evcmp_fix::<B, W16>(b, 6, d, ea),
        Insn::VpcmpgtdKqHvWv | Insn::VpcmpgtdKqHvWvVl => sem_ea::evcmp_fix::<B, W32>(b, 6, d, ea),
        Insn::VpcmpgtqKqHvWv | Insn::VpcmpgtqKqHvWvVl => sem_ea::evcmp_fix::<B, W64>(b, 6, d, ea),
        Insn::VpcmpbKqHvWvIb | Insn::VpcmpbKqHvWvIbVl => sem_ea::evcmp::<B, W8>(b, true, d, ea),
        Insn::VpcmpwKqHvWvIb | Insn::VpcmpwKqHvWvIbVl => sem_ea::evcmp::<B, W16>(b, true, d, ea),
        Insn::VpcmpdKqHvWvIb | Insn::VpcmpdKqHvWvIbVl => sem_ea::evcmp::<B, W32>(b, true, d, ea),
        Insn::VpcmpqKqHvWvIb | Insn::VpcmpqKqHvWvIbVl => sem_ea::evcmp::<B, W64>(b, true, d, ea),
        Insn::VpcmpubKqHvWvIb | Insn::VpcmpubKqHvWvIbVl => sem_ea::evcmp::<B, W8>(b, false, d, ea),
        Insn::VpcmpuwKqHvWvIb | Insn::VpcmpuwKqHvWvIbVl => sem_ea::evcmp::<B, W16>(b, false, d, ea),
        Insn::VpcmpudKqHvWvIb | Insn::VpcmpudKqHvWvIbVl => sem_ea::evcmp::<B, W32>(b, false, d, ea),
        Insn::VpcmpuqKqHvWvIb | Insn::VpcmpuqKqHvWvIbVl => sem_ea::evcmp::<B, W64>(b, false, d, ea),
        Insn::VpsrlwHvWvIbEvex | Insn::VpsrlwHvWvIbEvexVl => {
            sem_ea::epshift_i::<B, W16>(b, sem_ea::Psh::R, d, ea)
        }
        Insn::VpsrawHvWvIbEvex | Insn::VpsrawHvWvIbEvexVl => {
            sem_ea::epshift_i::<B, W16>(b, sem_ea::Psh::A, d, ea)
        }
        Insn::VpsllwHvWvIbEvex | Insn::VpsllwHvWvIbEvexVl => {
            sem_ea::epshift_i::<B, W16>(b, sem_ea::Psh::L, d, ea)
        }
        Insn::VpsrldHvWvIbEvex | Insn::VpsrldHvWvIbEvexVl => {
            sem_ea::epshift_i::<B, W32>(b, sem_ea::Psh::R, d, ea)
        }
        Insn::VpsradHvWvIbEvex | Insn::VpsradHvWvIbEvexVl => {
            sem_ea::epshift_i::<B, W32>(b, sem_ea::Psh::A, d, ea)
        }
        Insn::VpslldHvWvIbEvex | Insn::VpslldHvWvIbEvexVl => {
            sem_ea::epshift_i::<B, W32>(b, sem_ea::Psh::L, d, ea)
        }
        Insn::VpsrlqHvWvIbEvex | Insn::VpsrlqHvWvIbEvexVl => {
            sem_ea::epshift_i::<B, W64>(b, sem_ea::Psh::R, d, ea)
        }
        Insn::VpsllqHvWvIbEvex | Insn::VpsllqHvWvIbEvexVl => {
            sem_ea::epshift_i::<B, W64>(b, sem_ea::Psh::L, d, ea)
        }
        Insn::Vextracti32x8WvXvIb
        | Insn::Vextracti32x8WvXvIbVl
        | Insn::Vextracti64x4WvXvIb
        | Insn::Vextracti64x4WvXvIbVl => sem_ea::eextractx(b, 2, d, ea),
        Insn::Vextracti32x4WvXvIb
        | Insn::Vextracti32x4WvXvIbVl
        | Insn::Vextracti64x2WvXvIb
        | Insn::Vextracti64x2WvXvIbVl => sem_ea::eextractx(b, 1, d, ea),
        Insn::Vinserti32x8XvHvWvIb
        | Insn::Vinserti32x8XvHvWvIbVl
        | Insn::Vinserti64x4XvHvWvIb
        | Insn::Vinserti64x4XvHvWvIbVl => sem_ea::einsertx(b, 2, d.vex_w, d, ea),
        Insn::Vinserti32x4XvHvWvIb
        | Insn::Vinserti32x4XvHvWvIbVl
        | Insn::Vinserti64x2XvHvWvIb
        | Insn::Vinserti64x2XvHvWvIbVl => sem_ea::einsertx(b, 1, d.vex_w, d, ea),
        Insn::Vextractf128WvXvIb => sem_ea::vextractx128(b, d.imm as u8, d, ea),
        Insn::Vextracti128WvXvIb => sem_ea::vextractx128(b, d.imm as u8, d, ea),
        Insn::VbroadcastssXvWv => sem_ea::vbcastss(b, d, ea),
        Insn::VbroadcastssXvXv => sem_ea::vbcastss(b, d, ea),
        Insn::VbroadcastsdXvWv => sem_ea::vbcastsd(b, d, ea),
        Insn::VbroadcastsdXvXv => sem_ea::vbcastsd(b, d, ea),
        Insn::Vbroadcastf128XvWv => sem_ea::vbcastx128(b, d, ea),
        Insn::Vbroadcasti128XvWv => sem_ea::vbcastx128(b, d, ea),
        Insn::VbroadcastssXvWvEvex => sem_ea::ebroadcast(b, 32, d, ea),
        Insn::VbroadcastsdXvWvEvex => sem_ea::ebroadcast(b, 64, d, ea),
        Insn::VpbroadcastbXvWvEvex => sem_ea::ebroadcast(b, 8, d, ea),
        Insn::VpbroadcastwXvWvEvex => sem_ea::ebroadcast(b, 16, d, ea),
        Insn::VpbroadcastdXvWvEvex => sem_ea::ebroadcast(b, 32, d, ea),
        Insn::VpbroadcastqXvWvEvex => sem_ea::ebroadcast(b, 64, d, ea),
        Insn::VpbroadcastbXvEv => sem_ea::ebroadcast_gpr(b, 8, d, ea),
        Insn::VpbroadcastwXvEv => sem_ea::ebroadcast_gpr(b, 16, d, ea),
        Insn::VpbroadcastdXvEv => sem_ea::ebroadcast_gpr(b, 32, d, ea),
        Insn::VpbroadcastqXvEv => sem_ea::ebroadcast_gpr(b, 64, d, ea),
        Insn::VpbroadcastbXvWv => sem_ea::vpbroadcast(b, 8, d, ea),
        Insn::VpbroadcastwXvWv => sem_ea::vpbroadcast(b, 16, d, ea),
        Insn::VpbroadcastdXvWv => sem_ea::vpbroadcast(b, 32, d, ea),
        Insn::VpbroadcastqXvWv => sem_ea::vpbroadcast(b, 64, d, ea),
        // B1b-4b: VMASKMOV（ロード/ストア）と VGATHER（VSIB）。
        Insn::VmaskmovpsXvHvWv => sem_ea::vmaskmov_ld(b, 32, d, ea),
        Insn::VmaskmovpdXvHvWv => sem_ea::vmaskmov_ld(b, 64, d, ea),
        Insn::VmaskmovpsWvHvXv => sem_ea::vmaskmov_st(b, 32, d, ea),
        Insn::VmaskmovpdWvHvXv => sem_ea::vmaskmov_st(b, 64, d, ea),
        Insn::VpmaskmovdXvHvWv => sem_ea::vmaskmov_ld(b, 32, d, ea),
        Insn::VpmaskmovdWvHvXv => sem_ea::vmaskmov_st(b, 32, d, ea),
        Insn::VpmaskmovqXvHvWv => sem_ea::vmaskmov_ld(b, 64, d, ea),
        Insn::VpmaskmovqWvHvXv => sem_ea::vmaskmov_st(b, 64, d, ea),
        Insn::VpgatherddXvWvHv => sem_ea::vgather(b, false, d, seg),
        Insn::VpgatherqdXvWvHv => sem_ea::vgather(b, true, d, seg),
        Insn::VgatherdpsXvWvHv => sem_ea::vgather(b, false, d, seg),
        Insn::VgatherqpsXvWvHv => sem_ea::vgather(b, true, d, seg),
        // B1c-1: BMI1/BMI2（VEX の GPR 演算）と TZCNT。
        Insn::AndnGvByEv => sem_ea::andn(b, vw, reg, ea, d),
        Insn::BlsrByEv => sem_ea::bls(b, vw, 1, ea, d),
        Insn::BlsmskByEv => sem_ea::bls(b, vw, 2, ea, d),
        Insn::BlsiByEv => sem_ea::bls(b, vw, 3, ea, d),
        Insn::BextrGvEvBy => sem_ea::bextr(b, vw, reg, ea, d),
        Insn::BzhiGvEvBy => sem_ea::bzhi(b, vw, reg, ea, d),
        Insn::PdepGvByEv => sem_ea::pdep(b, vw, reg, ea, d),
        Insn::PextGvByEv => sem_ea::pext(b, vw, reg, ea, d),
        Insn::MulxGvByEv => sem_ea::vmulx(b, vw, reg, ea, d),
        Insn::ShlxGvEvBy => sem_ea::vshiftx(b, vw, 0, reg, ea, d),
        Insn::ShrxGvEvBy => sem_ea::vshiftx(b, vw, 1, reg, ea, d),
        Insn::SarxGvEvBy => sem_ea::vshiftx(b, vw, 2, reg, ea, d),
        Insn::RorxGvEvIb => sem_ea::rorx(b, vw, reg, ea, d),
        Insn::TzcntGvEv => sem_ea::tzcnt(b, w, reg, ea, d),
        // B1c-2: FMA（132/213/231 × 6 演算 × パック/スカラ）。
        // 要素幅は VEX.W（0=PS/SS、1=PD/SD）。
        Insn::Vfmadd132psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 0, 0, d, ea),
        Insn::Vfmsub132psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 1, 0, d, ea),
        Insn::Vfnmadd132psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 2, 0, d, ea),
        Insn::Vfnmsub132psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 3, 0, d, ea),
        Insn::Vfmaddsub132psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 4, 0, d, ea),
        Insn::Vfmsubadd132psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 5, 0, d, ea),
        Insn::Vfmadd213psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 0, 1, d, ea),
        Insn::Vfmsub213psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 1, 1, d, ea),
        Insn::Vfnmadd213psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 2, 1, d, ea),
        Insn::Vfnmsub213psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 3, 1, d, ea),
        Insn::Vfmaddsub213psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 4, 1, d, ea),
        Insn::Vfmsubadd213psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 5, 1, d, ea),
        Insn::Vfmadd231psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 0, 2, d, ea),
        Insn::Vfmsub231psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 1, 2, d, ea),
        Insn::Vfnmadd231psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 2, 2, d, ea),
        Insn::Vfnmsub231psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 3, 2, d, ea),
        Insn::Vfmaddsub231psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 4, 2, d, ea),
        Insn::Vfmsubadd231psXvHvWv => sem_ea::vfma(b, d.vex_w, false, 5, 2, d, ea),
        Insn::Vfmadd132ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 0, 0, d, ea),
        Insn::Vfmsub132ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 1, 0, d, ea),
        Insn::Vfnmadd132ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 2, 0, d, ea),
        Insn::Vfnmsub132ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 3, 0, d, ea),
        Insn::Vfmadd213ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 0, 1, d, ea),
        Insn::Vfmsub213ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 1, 1, d, ea),
        Insn::Vfnmadd213ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 2, 1, d, ea),
        Insn::Vfnmsub213ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 3, 1, d, ea),
        Insn::Vfmadd231ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 0, 2, d, ea),
        Insn::Vfmsub231ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 1, 2, d, ea),
        Insn::Vfnmadd231ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 2, 2, d, ea),
        Insn::Vfnmsub231ssXvHvWv => sem_ea::vfma(b, d.vex_w, true, 3, 2, d, ea),
        Insn::Vfmadd132pdXvHvWv => sem_ea::vfma(b, true, false, 0, 0, d, ea),
        Insn::Vfmsub132pdXvHvWv => sem_ea::vfma(b, true, false, 1, 0, d, ea),
        Insn::Vfnmadd132pdXvHvWv => sem_ea::vfma(b, true, false, 2, 0, d, ea),
        Insn::Vfnmsub132pdXvHvWv => sem_ea::vfma(b, true, false, 3, 0, d, ea),
        Insn::Vfmaddsub132pdXvHvWv => sem_ea::vfma(b, true, false, 4, 0, d, ea),
        Insn::Vfmsubadd132pdXvHvWv => sem_ea::vfma(b, true, false, 5, 0, d, ea),
        Insn::Vfmadd213pdXvHvWv => sem_ea::vfma(b, true, false, 0, 1, d, ea),
        Insn::Vfmsub213pdXvHvWv => sem_ea::vfma(b, true, false, 1, 1, d, ea),
        Insn::Vfnmadd213pdXvHvWv => sem_ea::vfma(b, true, false, 2, 1, d, ea),
        Insn::Vfnmsub213pdXvHvWv => sem_ea::vfma(b, true, false, 3, 1, d, ea),
        Insn::Vfmaddsub213pdXvHvWv => sem_ea::vfma(b, true, false, 4, 1, d, ea),
        Insn::Vfmsubadd213pdXvHvWv => sem_ea::vfma(b, true, false, 5, 1, d, ea),
        Insn::Vfmadd231pdXvHvWv => sem_ea::vfma(b, true, false, 0, 2, d, ea),
        Insn::Vfmsub231pdXvHvWv => sem_ea::vfma(b, true, false, 1, 2, d, ea),
        Insn::Vfnmadd231pdXvHvWv => sem_ea::vfma(b, true, false, 2, 2, d, ea),
        Insn::Vfnmsub231pdXvHvWv => sem_ea::vfma(b, true, false, 3, 2, d, ea),
        Insn::Vfmaddsub231pdXvHvWv => sem_ea::vfma(b, true, false, 4, 2, d, ea),
        Insn::Vfmsubadd231pdXvHvWv => sem_ea::vfma(b, true, false, 5, 2, d, ea),
        Insn::Vfmadd132sdXvHvWv => sem_ea::vfma(b, true, true, 0, 0, d, ea),
        Insn::Vfmsub132sdXvHvWv => sem_ea::vfma(b, true, true, 1, 0, d, ea),
        Insn::Vfnmadd132sdXvHvWv => sem_ea::vfma(b, true, true, 2, 0, d, ea),
        Insn::Vfnmsub132sdXvHvWv => sem_ea::vfma(b, true, true, 3, 0, d, ea),
        Insn::Vfmadd213sdXvHvWv => sem_ea::vfma(b, true, true, 0, 1, d, ea),
        Insn::Vfmsub213sdXvHvWv => sem_ea::vfma(b, true, true, 1, 1, d, ea),
        Insn::Vfnmadd213sdXvHvWv => sem_ea::vfma(b, true, true, 2, 1, d, ea),
        Insn::Vfnmsub213sdXvHvWv => sem_ea::vfma(b, true, true, 3, 1, d, ea),
        Insn::Vfmadd231sdXvHvWv => sem_ea::vfma(b, true, true, 0, 2, d, ea),
        Insn::Vfmsub231sdXvHvWv => sem_ea::vfma(b, true, true, 1, 2, d, ea),
        Insn::Vfnmadd231sdXvHvWv => sem_ea::vfma(b, true, true, 2, 2, d, ea),
        Insn::Vfnmsub231sdXvHvWv => sem_ea::vfma(b, true, true, 3, 2, d, ea),
        // B3b-2: AMD XOP/FMA4/TBM。FMA4 は XOP.8 と 66 0F 3A+is4 の
        // 両エンコードが同じ Insn を指す（4 オペランド、W で src2/src3 交換）。
        Insn::VfmaddpsXvHvWvIv => sem_ea::vfma4(b, false, false, 0, d, ea),
        Insn::VfmaddpdXvHvWvIv => sem_ea::vfma4(b, true, false, 0, d, ea),
        Insn::VfmaddssXvHvWvIv => sem_ea::vfma4(b, false, true, 0, d, ea),
        Insn::VfmaddsdXvHvWvIv => sem_ea::vfma4(b, true, true, 0, d, ea),
        Insn::VfmsubpsXvHvWvIv => sem_ea::vfma4(b, false, false, 1, d, ea),
        Insn::VfmsubpdXvHvWvIv => sem_ea::vfma4(b, true, false, 1, d, ea),
        Insn::VfmsubssXvHvWvIv => sem_ea::vfma4(b, false, true, 1, d, ea),
        Insn::VfmsubsdXvHvWvIv => sem_ea::vfma4(b, true, true, 1, d, ea),
        Insn::VfnmaddpsXvHvWvIv => sem_ea::vfma4(b, false, false, 2, d, ea),
        Insn::VfnmaddpdXvHvWvIv => sem_ea::vfma4(b, true, false, 2, d, ea),
        Insn::VfnmaddssXvHvWvIv => sem_ea::vfma4(b, false, true, 2, d, ea),
        Insn::VfnmaddsdXvHvWvIv => sem_ea::vfma4(b, true, true, 2, d, ea),
        Insn::VfnmsubpsXvHvWvIv => sem_ea::vfma4(b, false, false, 3, d, ea),
        Insn::VfnmsubpdXvHvWvIv => sem_ea::vfma4(b, true, false, 3, d, ea),
        Insn::VfnmsubssXvHvWvIv => sem_ea::vfma4(b, false, true, 3, d, ea),
        Insn::VfnmsubsdXvHvWvIv => sem_ea::vfma4(b, true, true, 3, d, ea),
        Insn::VfmaddsubpsXvHvWvIv => sem_ea::vfma4(b, false, false, 4, d, ea),
        Insn::VfmaddsubpdXvHvWvIv => sem_ea::vfma4(b, true, false, 4, d, ea),
        Insn::VfmsubaddpsXvHvWvIv => sem_ea::vfma4(b, false, false, 5, d, ea),
        Insn::VfmsubaddpdXvHvWvIv => sem_ea::vfma4(b, true, false, 5, d, ea),
        Insn::VpcmovXvHvWvIv => sem_ea::vpcmov(b, d, ea),
        // TBM（宛先 vvvv、幅は XOP.W）。XOP.A の BEXTR は imm32 制御形。
        Insn::BlcfillByEv => sem_ea::tbm(b, vw, 0, ea, d),
        Insn::BlsfillByEv => sem_ea::tbm(b, vw, 1, ea, d),
        Insn::BlcsByEv => sem_ea::tbm(b, vw, 2, ea, d),
        Insn::TzmskByEv => sem_ea::tbm(b, vw, 3, ea, d),
        Insn::BlcicByEv => sem_ea::tbm(b, vw, 4, ea, d),
        Insn::BlsicByEv => sem_ea::tbm(b, vw, 5, ea, d),
        Insn::T1mskcByEv => sem_ea::tbm(b, vw, 6, ea, d),
        Insn::BlciByEv => sem_ea::tbm(b, vw, 7, ea, d),
        Insn::BlcmskByEv => sem_ea::tbm(b, vw, 8, ea, d),
        Insn::BextrGvEvId => sem_ea::tbextr(b, vw, reg, ea, d),
        // VFRCZ とパックシフト/ローテート（カウントは vvvv）。
        Insn::VfrczpsXvWv => sem_ea::vfrcz(b, false, false, d, ea),
        Insn::VfrczpdXvWv => sem_ea::vfrcz(b, true, false, d, ea),
        Insn::VfrczssXvWv => sem_ea::vfrcz(b, false, true, d, ea),
        Insn::VfrczsdXvWv => sem_ea::vfrcz(b, true, true, d, ea),
        Insn::VprotbXvWvHv => sem_ea::vpsh(b, 2, 8, d, ea),
        Insn::VprotwXvWvHv => sem_ea::vpsh(b, 2, 16, d, ea),
        Insn::VprotdXvWvHv => sem_ea::vpsh(b, 2, 32, d, ea),
        Insn::VprotqXvWvHv => sem_ea::vpsh(b, 2, 64, d, ea),
        Insn::VpshlbXvWvHv => sem_ea::vpsh(b, 1, 8, d, ea),
        Insn::VpshlwXvWvHv => sem_ea::vpsh(b, 1, 16, d, ea),
        Insn::VpshldXvWvHv => sem_ea::vpsh(b, 1, 32, d, ea),
        Insn::VpshlqXvWvHv => sem_ea::vpsh(b, 1, 64, d, ea),
        Insn::VpshabXvWvHv => sem_ea::vpsh(b, 0, 8, d, ea),
        Insn::VpshawXvWvHv => sem_ea::vpsh(b, 0, 16, d, ea),
        Insn::VpshadXvWvHv => sem_ea::vpsh(b, 0, 32, d, ea),
        Insn::VpshaqXvWvHv => sem_ea::vpsh(b, 0, 64, d, ea),
        // VPCOM（レーン比較→全1/全0 マスク、imm8[2:0]=述語）。
        Insn::VpcombXvHvWvIb => sem_ea::vpcom(b, 8, true, d, ea),
        Insn::VpcomwXvHvWvIb => sem_ea::vpcom(b, 16, true, d, ea),
        Insn::VpcomdXvHvWvIb => sem_ea::vpcom(b, 32, true, d, ea),
        Insn::VpcomqXvHvWvIb => sem_ea::vpcom(b, 64, true, d, ea),
        Insn::VpcomubXvHvWvIb => sem_ea::vpcom(b, 8, false, d, ea),
        Insn::VpcomuwXvHvWvIb => sem_ea::vpcom(b, 16, false, d, ea),
        Insn::VpcomudXvHvWvIb => sem_ea::vpcom(b, 32, false, d, ea),
        Insn::VpcomuqXvHvWvIb => sem_ea::vpcom(b, 64, false, d, ea),
        // B1c-3: F16C の半精度変換。
        Insn::Vcvtph2psXvWv => sem_ea::vcvtph2ps(b, d, ea),
        Insn::Vcvtps2phWvXvIb => sem_ea::vcvtps2ph(b, d, ea),
        // レガシー PACK の xmm 形（新規マップ項目）。
        Insn::PacksswbXvWv => sem_ea::ppack::<B, W16>(b, false, d, ea),
        Insn::PackssdwXvWv => sem_ea::ppack::<B, W32>(b, false, d, ea),
        Insn::PackuswbXvWv => sem_ea::ppack::<B, W16>(b, true, d, ea),
        // パックシフト（カウントは xmm/m64 下位 64 または即値）。
        Insn::PsrlwXvWv => {
            let c = sem_ea::xm_lo64(b, ea)?;
            sem_ea::pshift::<B, W16>(b, sem_ea::Psh::R, c, d)
        }
        Insn::PsrldXvWv => {
            let c = sem_ea::xm_lo64(b, ea)?;
            sem_ea::pshift::<B, W32>(b, sem_ea::Psh::R, c, d)
        }
        Insn::PsrlqXvWv => {
            let c = sem_ea::xm_lo64(b, ea)?;
            sem_ea::pshift::<B, W64>(b, sem_ea::Psh::R, c, d)
        }
        Insn::PsrawXvWv => {
            let c = sem_ea::xm_lo64(b, ea)?;
            sem_ea::pshift::<B, W16>(b, sem_ea::Psh::A, c, d)
        }
        Insn::PsradXvWv => {
            let c = sem_ea::xm_lo64(b, ea)?;
            sem_ea::pshift::<B, W32>(b, sem_ea::Psh::A, c, d)
        }
        Insn::PsllwXvWv => {
            let c = sem_ea::xm_lo64(b, ea)?;
            sem_ea::pshift::<B, W16>(b, sem_ea::Psh::L, c, d)
        }
        Insn::PslldXvWv => {
            let c = sem_ea::xm_lo64(b, ea)?;
            sem_ea::pshift::<B, W32>(b, sem_ea::Psh::L, c, d)
        }
        Insn::PsllqXvWv => {
            let c = sem_ea::xm_lo64(b, ea)?;
            sem_ea::pshift::<B, W64>(b, sem_ea::Psh::L, c, d)
        }
        Insn::PsrlwWvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::pshift_i::<B, W16>(b, sem_ea::Psh::R, d.imm as u8, d)
        }
        Insn::PsrldWvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::pshift_i::<B, W32>(b, sem_ea::Psh::R, d.imm as u8, d)
        }
        Insn::PsrlqWvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::pshift_i::<B, W64>(b, sem_ea::Psh::R, d.imm as u8, d)
        }
        Insn::PsrawWvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::pshift_i::<B, W16>(b, sem_ea::Psh::A, d.imm as u8, d)
        }
        Insn::PsradWvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::pshift_i::<B, W32>(b, sem_ea::Psh::A, d.imm as u8, d)
        }
        Insn::PsllwWvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::pshift_i::<B, W16>(b, sem_ea::Psh::L, d.imm as u8, d)
        }
        Insn::PslldWvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::pshift_i::<B, W32>(b, sem_ea::Psh::L, d.imm as u8, d)
        }
        Insn::PsllqWvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::pshift_i::<B, W64>(b, sem_ea::Psh::L, d.imm as u8, d)
        }
        Insn::PsrldqWvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::byteshift(b, false, d.imm as u8, d)
        }
        Insn::PslldqWvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::byteshift(b, true, d.imm as u8, d)
        }
        // ===== MMX（接頭辞なし。P/Q = mm レジスタ形）=====
        Insn::PunpcklbwPvQv => sem_ea::mpunpck(b, 8, false, d, ea),
        Insn::PunpcklwdPvQv => sem_ea::mpunpck(b, 16, false, d, ea),
        Insn::PunpckldqPvQv => sem_ea::mpunpck(b, 32, false, d, ea),
        Insn::PunpckhbwPvQv => sem_ea::mpunpck(b, 8, true, d, ea),
        Insn::PunpckhwdPvQv => sem_ea::mpunpck(b, 16, true, d, ea),
        Insn::PunpckhdqPvQv => sem_ea::mpunpck(b, 32, true, d, ea),
        Insn::PacksswbPvQv => sem_ea::mpack::<B, W16>(b, false, d, ea),
        Insn::PackssdwPvQv => sem_ea::mpack::<B, W32>(b, false, d, ea),
        Insn::PackuswbPvQv => sem_ea::mpack::<B, W16>(b, true, d, ea),
        Insn::PcmpgtbPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::PcmpgtwPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::PcmpgtdPvQv => sem_ea::mint::<B, W32>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::PcmpeqbPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::PcmpeqwPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::PcmpeqdPvQv => sem_ea::mint::<B, W32>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::PsrlwPvQv => sem_ea::mshift::<B, W16>(b, sem_ea::Psh::R, d, ea),
        Insn::PsrldPvQv => sem_ea::mshift::<B, W32>(b, sem_ea::Psh::R, d, ea),
        Insn::PsrlqPvQv => sem_ea::mshift::<B, W64>(b, sem_ea::Psh::R, d, ea),
        Insn::PsrawPvQv => sem_ea::mshift::<B, W16>(b, sem_ea::Psh::A, d, ea),
        Insn::PsradPvQv => sem_ea::mshift::<B, W32>(b, sem_ea::Psh::A, d, ea),
        Insn::PsllwPvQv => sem_ea::mshift::<B, W16>(b, sem_ea::Psh::L, d, ea),
        Insn::PslldPvQv => sem_ea::mshift::<B, W32>(b, sem_ea::Psh::L, d, ea),
        Insn::PsllqPvQv => sem_ea::mshift::<B, W64>(b, sem_ea::Psh::L, d, ea),
        Insn::PsrlwQvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::mshift_i::<B, W16>(b, sem_ea::Psh::R, d.imm as u8, d)
        }
        Insn::PsrawQvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::mshift_i::<B, W16>(b, sem_ea::Psh::A, d.imm as u8, d)
        }
        Insn::PsllwQvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::mshift_i::<B, W16>(b, sem_ea::Psh::L, d.imm as u8, d)
        }
        Insn::PsrldQvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::mshift_i::<B, W32>(b, sem_ea::Psh::R, d.imm as u8, d)
        }
        Insn::PsradQvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::mshift_i::<B, W32>(b, sem_ea::Psh::A, d.imm as u8, d)
        }
        Insn::PslldQvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::mshift_i::<B, W32>(b, sem_ea::Psh::L, d.imm as u8, d)
        }
        Insn::PsrlqQvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::mshift_i::<B, W64>(b, sem_ea::Psh::R, d.imm as u8, d)
        }
        Insn::PsllqQvIb => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::mshift_i::<B, W64>(b, sem_ea::Psh::L, d.imm as u8, d)
        }
        Insn::PaddbPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::Add, d, ea),
        Insn::PaddwPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::Add, d, ea),
        Insn::PadddPvQv => sem_ea::mint::<B, W32>(b, sem_ea::Iop::Add, d, ea),
        Insn::PaddqPvQv => sem_ea::mint::<B, W64>(b, sem_ea::Iop::Add, d, ea),
        Insn::PsubbPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::Sub, d, ea),
        Insn::PsubwPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::Sub, d, ea),
        Insn::PsubdPvQv => sem_ea::mint::<B, W32>(b, sem_ea::Iop::Sub, d, ea),
        Insn::PsubqPvQv => sem_ea::mint::<B, W64>(b, sem_ea::Iop::Sub, d, ea),
        Insn::PaddsbPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::AddSatS, d, ea),
        Insn::PaddswPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::AddSatS, d, ea),
        Insn::PaddusbPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::AddSatU, d, ea),
        Insn::PadduswPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::AddSatU, d, ea),
        Insn::PsubsbPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::SubSatS, d, ea),
        Insn::PsubswPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::SubSatS, d, ea),
        Insn::PsubusbPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::SubSatU, d, ea),
        Insn::PsubuswPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::SubSatU, d, ea),
        Insn::PmullwPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::MulLo, d, ea),
        Insn::PavgbPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::Avg, d, ea),
        Insn::PavgwPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::Avg, d, ea),
        Insn::PminubPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::MinU, d, ea),
        Insn::PmaxubPvQv => sem_ea::mint::<B, W8>(b, sem_ea::Iop::MaxU, d, ea),
        Insn::PminswPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::MinS, d, ea),
        Insn::PmaxswPvQv => sem_ea::mint::<B, W16>(b, sem_ea::Iop::MaxS, d, ea),
        Insn::PandPvQv => sem_ea::mlogic(b, 0, d, ea),
        Insn::PandnPvQv => sem_ea::mlogic(b, 1, d, ea),
        Insn::PorPvQv => sem_ea::mlogic(b, 2, d, ea),
        Insn::PxorPvQv => sem_ea::mlogic(b, 3, d, ea),
        Insn::PmulhuwPvQv => sem_ea::mmulh(b, true, d, ea),
        Insn::PmulhwPvQv => sem_ea::mmulh(b, false, d, ea),
        Insn::PmuludqPvQv => sem_ea::mmuludq(b, d, ea),
        Insn::PmaddwdPvQv => sem_ea::mmaddwd(b, d, ea),
        Insn::PsadbwPvQv => sem_ea::msadbw(b, d, ea),
        Insn::MovdPvEv => sem_ea::movd_pv_ev(b, w, d, ea),
        Insn::MovdEvPv => sem_ea::movd_ev_pv(b, w, d, ea),
        Insn::MovqPvQv => sem_ea::movq_pv_qv(b, d, ea),
        Insn::MovqQvPv => sem_ea::movq_qv_pv(b, d, ea),
        Insn::PshufwPvQvIb => sem_ea::mshufw(b, d.imm as u8, d, ea),
        Insn::PinsrwPvEwIb => sem_ea::mpinsrw(b, d.imm as u8, d, ea),
        Insn::PextrwGvPvIb => sem_ea::mpextrw(b, d.imm as u8, ea, reg),
        Insn::PmovmskbGvQv => sem_ea::mmovmskb(b, ea, reg),
        Insn::MovntqQvPv => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::movq_qv_pv(b, d, ea)
        }
        Insn::MaskmovqPvQv => {
            if d.modrm < 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::maskmovq(b, d, ea, seg)
        }
        Insn::MaskmovdquXvXv => sem_ea::maskmovdqu(b, d, ea, seg),
        Insn::Emms => sem_ea::emms(b),
        // ===== 3DNow!（0F 0F /r imm8）=====
        Insn::Femms => sem_ea::femms(b),
        Insn::PfaddPqQq => sem_ea::dnow(b, sem_ea::Dop::Add, d, ea),
        Insn::PfsubPqQq => sem_ea::dnow(b, sem_ea::Dop::Sub, d, ea),
        Insn::PfsubrPqQq => sem_ea::dnow(b, sem_ea::Dop::Subr, d, ea),
        Insn::PfmulPqQq => sem_ea::dnow(b, sem_ea::Dop::Mul, d, ea),
        Insn::PfminPqQq => sem_ea::dnow(b, sem_ea::Dop::Min, d, ea),
        Insn::PfmaxPqQq => sem_ea::dnow(b, sem_ea::Dop::Max, d, ea),
        Insn::PfcmpeqPqQq => sem_ea::dnow(b, sem_ea::Dop::CmpEq, d, ea),
        Insn::PfcmpgePqQq => sem_ea::dnow(b, sem_ea::Dop::CmpGe, d, ea),
        Insn::PfcmpgtPqQq => sem_ea::dnow(b, sem_ea::Dop::CmpGt, d, ea),
        Insn::PfaccPqQq => sem_ea::dnow(b, sem_ea::Dop::Acc, d, ea),
        Insn::PfnaccPqQq => sem_ea::dnow(b, sem_ea::Dop::Nacc, d, ea),
        Insn::PfpnaccPqQq => sem_ea::dnow(b, sem_ea::Dop::Pnacc, d, ea),
        Insn::PswapdPqQq => sem_ea::dnow(b, sem_ea::Dop::Swap, d, ea),
        Insn::PfrcpPqQq => sem_ea::dnow(b, sem_ea::Dop::Rcp, d, ea),
        Insn::PfrsqrtPqQq => sem_ea::dnow(b, sem_ea::Dop::Rsqrt, d, ea),
        Insn::Pfrcpit1PqQq => sem_ea::dnow(b, sem_ea::Dop::RcpIt1, d, ea),
        Insn::Pfrsqit1PqQq => sem_ea::dnow(b, sem_ea::Dop::RsqrtIt1, d, ea),
        Insn::Pfrcpit2PqQq => sem_ea::dnow(b, sem_ea::Dop::RcpIt2, d, ea),
        Insn::Pf2idPqQq => sem_ea::dnow(b, sem_ea::Dop::F2Id, d, ea),
        Insn::Pf2iwPqQq => sem_ea::dnow(b, sem_ea::Dop::F2Iw, d, ea),
        Insn::Pi2fdPqQq => sem_ea::dnow(b, sem_ea::Dop::I2Fd, d, ea),
        Insn::Pi2fwPqQq => sem_ea::dnow(b, sem_ea::Dop::I2Fw, d, ea),
        Insn::PavgusbPqQq => sem_ea::dnow(b, sem_ea::Dop::AvgUsb, d, ea),
        Insn::PmulhrwPqQq => sem_ea::dnow(b, sem_ea::Dop::MulHrw, d, ea),
        // ===== SSE4a・AMD システム拡張 =====
        Insn::ExtrqWvIbIb => sem_ea::extrqi(b, d.imm as u8, d.imm2 as u8, d),
        Insn::ExtrqXvWv => sem_ea::extrqr(b, d, ea),
        Insn::InsertqXvWvIbIb => sem_ea::insertqi(b, d.imm as u8, d.imm2 as u8, d, ea),
        Insn::InsertqXvWv => sem_ea::insertqr(b, d, ea),
        Insn::MovntssMdXv => sem_ea::movnts(b, true, d, ea),
        Insn::MovntsdMqXv => sem_ea::movnts(b, false, d, ea),
        // MONITORX/MWAITX は単スレッド実行なので NOP 扱い
        // （MONITOR/MWAIT と同じ）。
        Insn::Monitorx | Insn::Mwaitx => sem::nop(b),
        Insn::Clzero => sem_ea::clzero(b, d),
        Insn::Rdpru => sem_ea::rdpru(b),
        // ===== 0F 38（SSSE3/SSE4.1/MOVBE）=====
        Insn::PshufbXvWv => sem_ea::pshufb(b, d, ea),
        Insn::PhaddwXvWv => sem_ea::phaddsub::<B, W16>(b, false, false, d, ea),
        Insn::PhadddXvWv => sem_ea::phaddsub::<B, W32>(b, false, false, d, ea),
        Insn::PhaddswXvWv => sem_ea::phaddsub::<B, W16>(b, false, true, d, ea),
        Insn::PhsubwXvWv => sem_ea::phaddsub::<B, W16>(b, true, false, d, ea),
        Insn::PhsubdXvWv => sem_ea::phaddsub::<B, W32>(b, true, false, d, ea),
        Insn::PhsubswXvWv => sem_ea::phaddsub::<B, W16>(b, true, true, d, ea),
        Insn::PmaddubswXvWv => sem_ea::pmaddubsw(b, d, ea),
        Insn::PmulhrswXvWv => sem_ea::pmulhrsw(b, d, ea),
        Insn::PsignbXvWv => sem_ea::psign::<B, W8>(b, d, ea),
        Insn::PsignwXvWv => sem_ea::psign::<B, W16>(b, d, ea),
        Insn::PsigndXvWv => sem_ea::psign::<B, W32>(b, d, ea),
        Insn::PabsbXvWv => sem_ea::pabs::<B, W8>(b, d, ea),
        Insn::PabswXvWv => sem_ea::pabs::<B, W16>(b, d, ea),
        Insn::PabsdXvWv => sem_ea::pabs::<B, W32>(b, d, ea),
        Insn::PtestXvWv => sem_ea::ptest(b, d, ea),
        Insn::PmovsxbwXvWv => sem_ea::pmovx(b, 8, 16, true, d, ea),
        Insn::PmovsxbdXvWv => sem_ea::pmovx(b, 8, 32, true, d, ea),
        Insn::PmovsxbqXvWv => sem_ea::pmovx(b, 8, 64, true, d, ea),
        Insn::PmovsxwdXvWv => sem_ea::pmovx(b, 16, 32, true, d, ea),
        Insn::PmovsxwqXvWv => sem_ea::pmovx(b, 16, 64, true, d, ea),
        Insn::PmovsxdqXvWv => sem_ea::pmovx(b, 32, 64, true, d, ea),
        Insn::PmovzxbwXvWv => sem_ea::pmovx(b, 8, 16, false, d, ea),
        Insn::PmovzxbdXvWv => sem_ea::pmovx(b, 8, 32, false, d, ea),
        Insn::PmovzxbqXvWv => sem_ea::pmovx(b, 8, 64, false, d, ea),
        Insn::PmovzxwdXvWv => sem_ea::pmovx(b, 16, 32, false, d, ea),
        Insn::PmovzxwqXvWv => sem_ea::pmovx(b, 16, 64, false, d, ea),
        Insn::PmovzxdqXvWv => sem_ea::pmovx(b, 32, 64, false, d, ea),
        Insn::PmuldqXvWv => sem_ea::pmuldq(b, d, ea),
        Insn::PmulldXvWv => sem_ea::pint::<B, W32>(b, sem_ea::Iop::MulLo, d, ea),
        Insn::PcmpeqqXvWv => sem_ea::pint::<B, W64>(b, sem_ea::Iop::CmpEq, d, ea),
        Insn::PcmpgtqXvWv => sem_ea::pint::<B, W64>(b, sem_ea::Iop::CmpGtS, d, ea),
        Insn::PminsbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::MinS, d, ea),
        Insn::PminsdXvWv => sem_ea::pint::<B, W32>(b, sem_ea::Iop::MinS, d, ea),
        Insn::PminuwXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::MinU, d, ea),
        Insn::PminudXvWv => sem_ea::pint::<B, W32>(b, sem_ea::Iop::MinU, d, ea),
        Insn::PmaxsbXvWv => sem_ea::pint::<B, W8>(b, sem_ea::Iop::MaxS, d, ea),
        Insn::PmaxsdXvWv => sem_ea::pint::<B, W32>(b, sem_ea::Iop::MaxS, d, ea),
        Insn::PmaxuwXvWv => sem_ea::pint::<B, W16>(b, sem_ea::Iop::MaxU, d, ea),
        Insn::PmaxudXvWv => sem_ea::pint::<B, W32>(b, sem_ea::Iop::MaxU, d, ea),
        Insn::PackusdwXvWv => sem_ea::packusdw(b, d, ea),
        Insn::MovntdqaXvWv => sem_ea::mov_x_w(b, d, ea),
        Insn::MovbeGvMv => sem_ea::movbe_ld(b, w, reg, d, ea),
        Insn::MovbeMvGv => sem_ea::movbe_st(b, w, reg, d, ea),
        Insn::PblendvbXvWv => sem_ea::pblendvb(b, d, ea),
        Insn::BlendvpsXvWv => sem_ea::blendv(b, d, ea, 32),
        Insn::BlendvpdXvWv => sem_ea::blendv(b, d, ea, 64),
        Insn::PhminposuwXvWv => sem_ea::phminposuw(b, d, ea),
        Insn::Crc32GvEb => sem_ea::crc32(b, 8, d, ea),
        Insn::Crc32GvEv => sem_ea::crc32(b, u32::from(w), d, ea),
        // SSSE3 の MMX 形。
        Insn::PshufbPvQv => sem_ea::pshufb64(b, d, ea),
        Insn::PhaddwPvQv => sem_ea::phaddsub64::<B, W16>(b, false, false, d, ea),
        Insn::PhadddPvQv => sem_ea::phaddsub64::<B, W32>(b, false, false, d, ea),
        Insn::PhaddswPvQv => sem_ea::phaddsub64::<B, W16>(b, false, true, d, ea),
        Insn::PhsubwPvQv => sem_ea::phaddsub64::<B, W16>(b, true, false, d, ea),
        Insn::PhsubdPvQv => sem_ea::phaddsub64::<B, W32>(b, true, false, d, ea),
        Insn::PhsubswPvQv => sem_ea::phaddsub64::<B, W16>(b, true, true, d, ea),
        Insn::PmaddubswPvQv => sem_ea::pmaddubsw64(b, d, ea),
        Insn::PmulhrswPvQv => sem_ea::pmulhrsw64(b, d, ea),
        Insn::PsignbPvQv => sem_ea::psign64::<B, W8>(b, d, ea),
        Insn::PsignwPvQv => sem_ea::psign64::<B, W16>(b, d, ea),
        Insn::PsigndPvQv => sem_ea::psign64::<B, W32>(b, d, ea),
        Insn::PabsbPvQv => sem_ea::pabs64::<B, W8>(b, d, ea),
        Insn::PabswPvQv => sem_ea::pabs64::<B, W16>(b, d, ea),
        Insn::PabsdPvQv => sem_ea::pabs64::<B, W32>(b, d, ea),
        // ===== 0F 3A =====
        Insn::BlendpsXvWvIb => sem_ea::blendp(b, 32, d.imm as u8, d, ea),
        Insn::BlendpdXvWvIb => sem_ea::blendp(b, 64, d.imm as u8, d, ea),
        Insn::PblendwXvWvIb => sem_ea::blendp(b, 16, d.imm as u8, d, ea),
        Insn::PalignrXvWvIb => sem_ea::palignr(b, d.imm as u8, d, ea),
        Insn::PextrbEbXv => sem_ea::pextrx(b, 8, d.imm as u8, d, ea),
        Insn::PextrwEwXv => sem_ea::pextrx(b, 16, d.imm as u8, d, ea),
        Insn::PextrdEdXv => {
            sem_ea::pextrx(b, if d.rex & 8 != 0 { 64 } else { 32 }, d.imm as u8, d, ea)
        }
        Insn::ExtractpsEdXv => sem_ea::pextrx(b, 32, d.imm as u8, d, ea),
        Insn::PinsrbXvEbIb => sem_ea::pinsrx(b, 8, d.imm as u8, d, ea),
        Insn::PinsrdXvEdIb => {
            sem_ea::pinsrx(b, if d.rex & 8 != 0 { 64 } else { 32 }, d.imm as u8, d, ea)
        }
        Insn::InsertpsXvWvIb => sem_ea::insertps(b, d.imm as u8, d, ea),
        Insn::RoundpsXvWvIb => sem_ea::round_p(b, 32, d.imm as u8, d, ea),
        Insn::RoundpdXvWvIb => sem_ea::round_p(b, 64, d.imm as u8, d, ea),
        Insn::RoundssXvWvIb => sem_ea::round_s(b, 32, d.imm as u8, d, ea),
        Insn::RoundsdXvWvIb => sem_ea::round_s(b, 64, d.imm as u8, d, ea),
        Insn::DppsXvWvIb => sem_ea::dpp(b, 32, d.imm as u8, d, ea),
        Insn::DppdXvWvIb => sem_ea::dpp(b, 64, d.imm as u8, d, ea),
        Insn::MpsadbwXvWvIb => sem_ea::mpsadbw(b, d.imm as u8, d, ea),
        Insn::PalignrPvQvIb => sem_ea::palignr64(b, d.imm as u8, d, ea),
        Insn::PcmpestriXvWvIb => sem_ea::pxstr(b, true, true, d.imm as u8, d, ea),
        Insn::PcmpestrmXvWvIb => sem_ea::pxstr(b, true, false, d.imm as u8, d, ea),
        Insn::PcmpistriXvWvIb => sem_ea::pxstr(b, false, true, d.imm as u8, d, ea),
        Insn::PcmpistrmXvWvIb => sem_ea::pxstr(b, false, false, d.imm as u8, d, ea),
        // AES-NI と PCLMULQDQ。
        Insn::AesimcXvWv => sem_ea::aesround(b, 4, d, ea),
        Insn::AesencXvWv => sem_ea::aesround(b, 0, d, ea),
        Insn::AesenclastXvWv => sem_ea::aesround(b, 1, d, ea),
        Insn::AesdecXvWv => sem_ea::aesround(b, 2, d, ea),
        Insn::AesdeclastXvWv => sem_ea::aesround(b, 3, d, ea),
        Insn::AeskeygenassistXvWvIb => sem_ea::aeskeygenassist(b, d.imm as u8, d, ea),
        Insn::PclmulqdqXvWvIb => sem_ea::pclmulqdq(b, d.imm as u8, d, ea),
        // SHA-NI と GFNI。
        Insn::Sha1rnds4XvWvIb => sem_ea::sha1rnds4(b, d.imm as u8, d, ea),
        Insn::Sha1nexteXvWv => sem_ea::sha1nexte(b, d, ea),
        Insn::Sha1msg1XvWv => sem_ea::sha1msg1(b, d, ea),
        Insn::Sha1msg2XvWv => sem_ea::sha1msg2(b, d, ea),
        Insn::Sha256rnds2XvWv => sem_ea::sha256rnds2(b, d, ea),
        Insn::Sha256msg1XvWv => sem_ea::sha256msg1(b, d, ea),
        Insn::Sha256msg2XvWv => sem_ea::sha256msg2(b, d, ea),
        Insn::Gf2p8mulbXvWv => sem_ea::gf2p8mulb(b, d, ea),
        Insn::Gf2p8affineqbXvWvIb => sem_ea::gf2p8affine(b, false, d.imm as u8, d, ea),
        Insn::Gf2p8affineinvqbXvWvIb => sem_ea::gf2p8affine(b, true, d.imm as u8, d, ea),
        _ => return Ok(None),
    };
    r.map(|()| Some(true))
}
