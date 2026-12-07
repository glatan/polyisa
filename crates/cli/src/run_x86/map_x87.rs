// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! オペコード表（map）経路の x87 FPU 命令ディスパッチである。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::decode::Rm;
use polyisa_guest_x86::sem_ea;
use polyisa_sem::{Backend, W64};

#[allow(clippy::too_many_lines)]
pub(super) fn dispatch_map_x87<B: Backend>(
    b: &mut B,
    d: &polyisa_guest_x86::MapDec,
    ea: &Rm<B::V<W64>>,
    mode: u8,
) -> Result<Option<bool>, B::Exit> {
    let r: Result<(), B::Exit> = match d.insn {
        // ===== x87（D8-DF）。mod=11 は r/m フィールドを ST(i) として
        // 扱い、それ以外はメモリ形。ステータスワード依存の比較系は
        // 未モデルのため旧経路へフォールバックする。
        Insn::FaddM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::farith_st(b, sem_ea::FAr::Add, d.modrm & 7, false, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::Add, ea, 32)
            }
        }
        Insn::FmulM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::farith_st(b, sem_ea::FAr::Mul, d.modrm & 7, false, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::Mul, ea, 32)
            }
        }
        Insn::FsubM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::farith_st(b, sem_ea::FAr::Sub, d.modrm & 7, false, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::Sub, ea, 32)
            }
        }
        Insn::FsubrM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::farith_st(b, sem_ea::FAr::SubR, d.modrm & 7, false, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::SubR, ea, 32)
            }
        }
        Insn::FdivM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::farith_st(b, sem_ea::FAr::Div, d.modrm & 7, false, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::Div, ea, 32)
            }
        }
        Insn::FdivrM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::farith_st(b, sem_ea::FAr::DivR, d.modrm & 7, false, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::DivR, ea, 32)
            }
        }
        Insn::FldM32 => {
            if d.modrm >= 0xC0 {
                polyisa_guest_x86::sem::fld_st(b, d.modrm & 7)
            } else {
                sem_ea::fld_m(b, ea, 32)
            }
        }
        Insn::FxchSti => {
            if d.modrm >= 0xC0 {
                polyisa_guest_x86::sem::fxch_st(b, d.modrm & 7)
            } else {
                return Ok(Some(false));
            }
        }
        Insn::FstM32 => {
            if d.modrm >= 0xC0 {
                // mod=11 rm=0 は FNOP。残りは未定義。
                if d.modrm & 7 == 0 {
                    Ok(())
                } else {
                    return Ok(Some(false));
                }
            } else {
                sem_ea::fst_m(b, ea, 32, false)
            }
        }
        Insn::FstpM32 => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fst_m(b, ea, 32, true)
        }
        Insn::X87d94 => {
            if d.modrm >= 0xC0 {
                match d.modrm & 7 {
                    0 => sem_ea::fchs_abs(b, false),
                    1 => sem_ea::fchs_abs(b, true),
                    4 => sem_ea::ftst_st(b),
                    5 => sem_ea::fxam_st(b),
                    _ => return Ok(Some(false)),
                }
            } else {
                sem_ea::fldenv_m(b, ea, mode, d.osize)
            }
        }
        Insn::FldcwM16 => {
            if d.modrm >= 0xC0 {
                // D9 E8+i: FLD1/L2T/L2E/PI/LG2/LN2/Z。rm=7 は未定義。
                if d.modrm & 7 == 7 {
                    return Ok(Some(false));
                }
                sem_ea::fld_const(b, d.modrm & 7)
            } else {
                sem_ea::fldcw_m(b, ea)
            }
        }
        Insn::X87d96 => {
            if d.modrm >= 0xC0 {
                match d.modrm & 7 {
                    // 0-3: F2XM1/FYL2X/FPTAN/FPATAN は softfloat 超越関数なし。
                    4 => sem_ea::fxtract_st(b),
                    5 => sem_ea::fprem_st(b, true),
                    6 => sem_ea::fdecstp(b, false),
                    7 => sem_ea::fdecstp(b, true),
                    _ => return Ok(Some(false)),
                }
            } else {
                sem_ea::fnstenv_m(b, ea, mode, d.osize)
            }
        }
        Insn::FnstcwM16 => {
            if d.modrm >= 0xC0 {
                match d.modrm & 7 {
                    0 => sem_ea::fprem_st(b, false),
                    // 1: FYL2XP1、3: FSINCOS、6/7: FSIN/FCOS は超越関数なし。
                    2 => sem_ea::fsqrt_st(b),
                    4 => sem_ea::frndint_st(b),
                    5 => sem_ea::fscale_st(b),
                    _ => return Ok(Some(false)),
                }
            } else {
                sem_ea::fnstcw_m(b, ea)
            }
        }
        Insn::FiaddM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::fcmov_cc(b, 0, d.modrm & 7)
            } else {
                sem_ea::fiarith_m(b, sem_ea::FAr::Add, ea, 32)
            }
        }
        Insn::FimulM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::fcmov_cc(b, 1, d.modrm & 7)
            } else {
                sem_ea::fiarith_m(b, sem_ea::FAr::Mul, ea, 32)
            }
        }
        Insn::FicomM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::fcmov_cc(b, 2, d.modrm & 7)
            } else {
                return Ok(Some(false));
            }
        }
        Insn::FicompM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::fcmov_cc(b, 3, d.modrm & 7)
            } else {
                return Ok(Some(false));
            }
        }
        Insn::FisubM32 => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fiarith_m(b, sem_ea::FAr::Sub, ea, 32)
        }
        Insn::FisubrM32 => {
            if d.modrm >= 0xC0 {
                // DA E9: FUCOMPP。rm!=1 は未定義。
                if d.modrm & 7 == 1 {
                    return sem_ea::fucompp_st(b).map(|()| Some(true));
                }
                return Ok(Some(false));
            }
            sem_ea::fiarith_m(b, sem_ea::FAr::SubR, ea, 32)
        }
        Insn::FidivM32 => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fiarith_m(b, sem_ea::FAr::Div, ea, 32)
        }
        Insn::FidivrM32 => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fiarith_m(b, sem_ea::FAr::DivR, ea, 32)
        }
        Insn::FildM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::fcmov_cc(b, 4, d.modrm & 7)
            } else {
                sem_ea::fild_m(b, ea, 32)
            }
        }
        Insn::FisttpM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::fcmov_cc(b, 5, d.modrm & 7)
            } else {
                sem_ea::fisttp_m(b, ea, 32)
            }
        }
        Insn::FistM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::fcmov_cc(b, 6, d.modrm & 7)
            } else {
                sem_ea::fist_m(b, ea, 32, false)
            }
        }
        Insn::FistpM32 => {
            if d.modrm >= 0xC0 {
                sem_ea::fcmov_cc(b, 7, d.modrm & 7)
            } else {
                sem_ea::fist_m(b, ea, 32, true)
            }
        }
        Insn::X87db4 => {
            if d.modrm >= 0xC0 {
                match d.modrm & 7 {
                    2 => sem_ea::fclex(b),
                    3 => sem_ea::finit(b),
                    _ => return Ok(Some(false)),
                }
            } else {
                return Ok(Some(false));
            }
        }
        Insn::FldM80 => {
            if d.modrm >= 0xC0 {
                polyisa_guest_x86::sem::fucomi_st(b, d.modrm & 7)
            } else {
                sem_ea::fld_m(b, ea, 80)
            }
        }
        Insn::FcomiSti => {
            if d.modrm >= 0xC0 {
                polyisa_guest_x86::sem::fcomi_st(b, d.modrm & 7)
            } else {
                return Ok(Some(false));
            }
        }
        Insn::FstpM80 => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fst_m(b, ea, 80, true)
        }
        Insn::FaddM64 => {
            if d.modrm >= 0xC0 {
                sem_ea::farith_st(b, sem_ea::FAr::Add, d.modrm & 7, true, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::Add, ea, 64)
            }
        }
        Insn::FmulM64 => {
            if d.modrm >= 0xC0 {
                sem_ea::farith_st(b, sem_ea::FAr::Mul, d.modrm & 7, true, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::Mul, ea, 64)
            }
        }
        Insn::FsubM64 => {
            if d.modrm >= 0xC0 {
                // DC E0+i FSUBR: st(i) = st(0) - st(i)
                sem_ea::farith_st(b, sem_ea::FAr::SubR, d.modrm & 7, true, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::Sub, ea, 64)
            }
        }
        Insn::FsubrM64 => {
            if d.modrm >= 0xC0 {
                // DC E8+i FSUB: st(i) = st(i) - st(0)
                sem_ea::farith_st(b, sem_ea::FAr::Sub, d.modrm & 7, true, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::SubR, ea, 64)
            }
        }
        Insn::FdivM64 => {
            if d.modrm >= 0xC0 {
                // DC F0+i FDIVR: st(i) = st(0) / st(i)
                sem_ea::farith_st(b, sem_ea::FAr::DivR, d.modrm & 7, true, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::Div, ea, 64)
            }
        }
        Insn::FdivrM64 => {
            if d.modrm >= 0xC0 {
                // DC F8+i FDIV: st(i) = st(i) / st(0)
                sem_ea::farith_st(b, sem_ea::FAr::Div, d.modrm & 7, true, false)
            } else {
                sem_ea::farith_m(b, sem_ea::FAr::DivR, ea, 64)
            }
        }
        Insn::FldM64 => {
            if d.modrm >= 0xC0 {
                sem_ea::ffree(b, d.modrm & 7)
            } else {
                sem_ea::fld_m(b, ea, 64)
            }
        }
        Insn::FisttpM64 => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fisttp_m(b, ea, 64)
        }
        Insn::FstM64 => {
            if d.modrm >= 0xC0 {
                sem_ea::fst_sti(b, d.modrm & 7, false)
            } else {
                sem_ea::fst_m(b, ea, 64, false)
            }
        }
        Insn::FstpM64 => {
            if d.modrm >= 0xC0 {
                sem_ea::fst_sti(b, d.modrm & 7, true)
            } else {
                sem_ea::fst_m(b, ea, 64, true)
            }
        }
        Insn::FcomM32 => sem_ea::fcom_m(b, 32, d, ea, false),
        Insn::FcompM32 => sem_ea::fcom_m(b, 32, d, ea, true),
        Insn::FcomM64 => sem_ea::fcom_m(b, 64, d, ea, false),
        Insn::FcompM64 => sem_ea::fcom_m(b, 64, d, ea, true),
        Insn::FicomM16 => {
            // DE /2,/3: mod=11 は割り当てなし。
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::ficom_m16(b, ea, false)
        }
        Insn::FicompM16 => {
            if d.modrm >= 0xC0 {
                // DE D9: FCOMPP。rm!=1 は未定義。
                if d.modrm & 7 == 1 {
                    return sem_ea::fcompp_st(b).map(|()| Some(true));
                }
                return Ok(Some(false));
            }
            sem_ea::ficom_m16(b, ea, true)
        }
        Insn::X87dd4 => {
            // DD /4: mem=FRSTOR m108、mod=11 は DD E0+i FUCOM st(i)。
            if d.modrm >= 0xC0 {
                sem_ea::fucom_sti(b, d.modrm & 7, false)
            } else {
                sem_ea::frstor_m(b, ea, mode, d.osize)
            }
        }
        Insn::X87dd5 => {
            // DD /5: mem は未定義、mod=11 は DD E8+i FUCOMP st(i)。
            if d.modrm >= 0xC0 {
                sem_ea::fucom_sti(b, d.modrm & 7, true)
            } else {
                return Ok(Some(false));
            }
        }
        Insn::X87dd6 => {
            // DD /6: mem=FNSAVE m108。mod=11 は未定義。
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fnsave_m(b, ea, mode, d.osize)
        }
        Insn::FnstswM16 => {
            // DD /7: mem=FNSTSW m16、mod=11 は DD F8+i FSTP st(i)。
            if d.modrm >= 0xC0 {
                sem_ea::fst_sti(b, d.modrm & 7, true)
            } else {
                sem_ea::fnstsw_m16(b, ea)
            }
        }
        Insn::FiaddM16 => {
            if d.modrm >= 0xC0 {
                sem_ea::farith_st(b, sem_ea::FAr::Add, d.modrm & 7, true, true)
            } else {
                sem_ea::fiarith_m(b, sem_ea::FAr::Add, ea, 16)
            }
        }
        Insn::FimulM16 => {
            if d.modrm >= 0xC0 {
                sem_ea::farith_st(b, sem_ea::FAr::Mul, d.modrm & 7, true, true)
            } else {
                sem_ea::fiarith_m(b, sem_ea::FAr::Mul, ea, 16)
            }
        }
        Insn::FisubM16 => {
            if d.modrm >= 0xC0 {
                // DE E0+i FSUBRP: st(i) = st(0) - st(i), pop
                sem_ea::farith_st(b, sem_ea::FAr::SubR, d.modrm & 7, true, true)
            } else {
                sem_ea::fiarith_m(b, sem_ea::FAr::Sub, ea, 16)
            }
        }
        Insn::FisubrM16 => {
            if d.modrm >= 0xC0 {
                // DE E8+i FSUBP: st(i) = st(i) - st(0), pop
                sem_ea::farith_st(b, sem_ea::FAr::Sub, d.modrm & 7, true, true)
            } else {
                sem_ea::fiarith_m(b, sem_ea::FAr::SubR, ea, 16)
            }
        }
        Insn::FidivM16 => {
            if d.modrm >= 0xC0 {
                // DE F0+i FDIVRP: st(i) = st(0) / st(i), pop
                sem_ea::farith_st(b, sem_ea::FAr::DivR, d.modrm & 7, true, true)
            } else {
                sem_ea::fiarith_m(b, sem_ea::FAr::Div, ea, 16)
            }
        }
        Insn::FidivrM16 => {
            if d.modrm >= 0xC0 {
                // DE F8+i FDIVP: st(i) = st(i) / st(0), pop
                sem_ea::farith_st(b, sem_ea::FAr::Div, d.modrm & 7, true, true)
            } else {
                sem_ea::fiarith_m(b, sem_ea::FAr::DivR, ea, 16)
            }
        }
        Insn::FildM16 => {
            if d.modrm >= 0xC0 {
                sem_ea::ffreep(b, d.modrm & 7)
            } else {
                sem_ea::fild_m(b, ea, 16)
            }
        }
        Insn::FisttpM16 => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fisttp_m(b, ea, 16)
        }
        Insn::FistM16 => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fist_m(b, ea, 16, false)
        }
        Insn::FistpM16 => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fist_m(b, ea, 16, true)
        }
        Insn::FbldM80 => {
            if d.modrm >= 0xC0 {
                // DF E0 = FNSTSW AX。E1-E7 は未定義。
                if d.modrm & 7 == 0 {
                    sem_ea::fnstsw_ax(b);
                    Ok(())
                } else {
                    return Ok(Some(false));
                }
            } else {
                sem_ea::fbld_m(b, ea)
            }
        }
        Insn::FildM64 => {
            if d.modrm >= 0xC0 {
                polyisa_guest_x86::sem::fucomip_st(b, d.modrm & 7)
            } else {
                sem_ea::fild_m(b, ea, 64)
            }
        }
        Insn::FbstpM80 => {
            if d.modrm >= 0xC0 {
                // FCOMIP も旗の規則は FUCOMIP と同じ。
                polyisa_guest_x86::sem::fucomip_st(b, d.modrm & 7)
            } else {
                sem_ea::fbstp_m(b, ea)
            }
        }
        Insn::FistpM64 => {
            if d.modrm >= 0xC0 {
                return Ok(Some(false));
            }
            sem_ea::fist_m(b, ea, 64, true)
        }
        _ => return Ok(None),
    };
    r.map(|()| Some(true))
}
