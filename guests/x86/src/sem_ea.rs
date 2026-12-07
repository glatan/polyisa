// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! オペコード表経路の意味論。被演算子を `Rm`（レジスタ直接 or
//! 実効アドレス）と幅で受け、アドレス形ごとの直積を避ける。
//!
//! Ref: SPEC-X86-INTEL-SDM (v093) Vol.2.

mod avx512_mask;
mod avx512_vec;
mod bit_bmi;
mod crypto_gfni;
mod fma_xop;
mod gpr_alu;
mod gpr_muldiv_bcd;
mod mmx_3dnow;
mod sse_avx_fp;
mod sse_avx_int;
mod sse_avx_move;
mod stack_flow;
mod system;
mod x87_arith;
mod x87_env;
mod xsave;

pub use avx512_mask::{
    eklogic, ekmov_ld, ekmov_st, eknot, ekshift, ektest, ekunpck, epmov2m, epmovm2, evcmp,
    evcmp_fix, evcmpf, evtestm,
};
pub use avx512_vec::{
    eabs, eblendm, ebroadcast, ebroadcast_gpr, ecvtdq2pd, edownc, eextractx, efloat, einsertx,
    eint, eintw, elogic, emovdqu, emovdqu_bw, emovs, eperm, eperm2, epmovx, epshift_i, erot,
    eshiftv, eshld, eshufb, eternlog,
};
pub use bit_bmi::{
    Sh, ShiftCnt, andn, bextr, bls, bsfx, bt_op, bzhi, crc32, lzcnt, pdep, pext, popcnt, rorx,
    shift, shxd, tbextr, tbm, tzcnt, vmulx, vshiftx,
};
pub use crypto_gfni::{
    aeskeygenassist, aesround, gf2p8affine, gf2p8mulb, pclmulqdq, sha1msg1, sha1msg2, sha1nexte,
    sha1rnds4, sha256msg1, sha256msg2, sha256rnds2, vaesimc, vaeskeygenassist, vaesround,
    vgf2p8affine, vgf2p8mulb, vpclmulqdq,
};
pub use fma_xop::{vcvtph2ps, vcvtps2ph, vfma, vfma4, vfrcz, vpcmov, vpcom, vpermil2, vpsh};
pub use gpr_alu::{
    Alu, Src, adcx, alu, bswap, ccmp, cdq, cmov, cmpccxadd, cmpxchg, cmpxchg_m, ctest, cwde,
    flagop, incdec, int_n, lahf, lea, mov_e, mov_moffs_ld, mov_moffs_st, mov_r, movbe_ld, movbe_st,
    movzx, neg, nop, not, rao_op, sahf, setcc, test, trap, undefined, xadd, xchg,
};
pub use gpr_muldiv_bcd::{aaa_aas, aad, aam, daa, das, divx, imul2, imul3, mulx, salc};
pub use mmx_3dnow::{
    Dop, cvtpd2pi, cvtpi2pd, cvtpi2ps, cvtps2pi, dnow, emms, femms, maskmovdqu, maskmovq, mint,
    mlogic, mmaddwd, mmovmskb, mmulh, mmuludq, mmx_entry, mmx_written, movd_ev_pv, movd_pv_ev,
    movdq2q, movq_pv_qv, movq_qv_pv, movq2dq, mpack, mpextrw, mpinsrw, mpunpck, msadbw, mshift,
    mshift_i, mshufw, pabs64, palignr64, phaddsub64, pmaddubsw64, pmulhrsw64, pshufb64, psign64,
};
pub use sse_avx_fp::{
    CvtK, Fop, addsub, cvtf2i, cvtff, cvtsi, dpp, ecvttusi, ecvtusi, ldmxcsr, pcvtp, pfloat,
    phaddsub_f, rcp_rs, rcp_rs_s, round_p, round_s, scmp, sfloat, stmxcsr, ucomis, vaddsub, vcomx,
    vcvtp, vcvtsf, vcvtsi, vdpp, vpfloat, vphaddsub_f, vrcp_rs, vrcp_rs_s, vroundp, vrounds,
    vsfloat,
};
pub use sse_avx_int::{
    Iop, Psh, blendp, blendv, byteshift, extrqi, extrqr, insertps, insertqi, insertqr, mpsadbw,
    pabs, packusdw, palignr, pblendvb, pextrx, phaddsub, phminposuw, pinsrx, pint, pmaddubsw,
    pmaddwd, pmovx, pmuldq, pmulhrsw, pmuludq, ppack, psadbw, pshift, pshift_i, pshufb, psign,
    ptest, pxstr, vbyteshift, vmpsadbw, vpabs, vpalignr, vpblendd, vpdp, vphaddsub, vphminposuw,
    vpint, vpmadd52, vpmaddubsw, vpmaddwd, vpmuldq, vpmulhrsw, vpmuludq, vpsadbw, vpshift,
    vpshift_i, vpshiftv, vptest, vtestf,
};
pub use sse_avx_move::{
    Lop, logic128, mov_w_x, mov_x_w, movd_e_x, movd_x_e, movh_d, movh_st, movhlps_d, movl_d,
    movl_st, movlhps_d, movmsk, movnts, movq_w_x, movq_x_w, movs_ld, movs_st, pextrw, pinsrw,
    pshuf, punpck, shufp, vbcastsd, vbcastss, vbcastx128, vblendp, vblendv, vdupps, vextractx128,
    vgather, vinsertps, vinsertx128, vlogic, vmaskmov_ld, vmaskmov_st, vmov_w_x, vmov_x_w,
    vmovd_x_e, vmovddup, vmovh_ld, vmovhlps, vmovl_ld, vmovlhps, vmovmsk, vmovntdqa, vmovq_w_x,
    vmovq_x_w, vmovs_ld, vmovs_st, vpack, vpbroadcast, vperm2x128, vpermd, vpermilp_i, vpermilp_v,
    vpermq, vpinsrx, vpmovx, vpshuf, vpshufb, vpunpck, vshufp, vzero, xm_lo64,
};
pub use stack_flow::{
    Str, call_rel, call_rm, callf_ptr, enter, far_rm, int_real, into_real, iret_real, jcc, jmp_rel,
    jmp_rm, jmpf_ptr, leave16, loopcc, pop_v, pop2, popa, push_v, push2, pusha, ret, retf,
    stack_span_chk, str_op, xlat,
};
pub use system::{
    arpl, bound, cf_clear, clzero, fp_exception, fp_exception_real, fsgsbase, io_in, io_out,
    lar_lsl, lgdt, lidt, lldt, lmsw, load_far, mem_hint, mov_sr_ld, mov_sr_st, movdir64b, pop_sr,
    protection, push_sr, rdmsr, rdpid, rdpkru, rdpmc, rdpru, rdrand, rdssp, rdtsc, rdtscp, sgdt,
    sidt, sldt, smsw, sysenter, sysexit, urdmsr, verrw, wrmsr, wrpkru, x87_has_unmasked_pending,
    xbegin, xtest,
};
pub use x87_arith::{
    FAr, farith_m, farith_st, fchs_abs, fcmov, fcmov_cc, fcom_m, fcom_sti, fcompp_st, fiarith_m,
    ficom_m16, fild_m, fist_m, fisttp_m, fld_const, fld_m, fprem_st, frndint_st, fscale_st,
    fsqrt_st, fst_m, fst_sti, ftst_st, fucom_sti, fucompp_st, fxam_st, fxtract_st,
};
pub use x87_env::{
    fbld_m, fbstp_m, fclex, fdecstp, ffree, ffreep, finit, fldcw_m, fldenv_m, fnsave_m, fnstcw_m,
    fnstenv_m, fnstsw_ax, fnstsw_m16, frstor_m,
};
pub use xsave::{
    fxrstor, fxrstor_area, fxsave, fxsave_area, xgetbv, xrstor, xrstor_area_mask, xrstor_init_mask,
    xsave, xsave_align_chk, xsave_area_mask, xsetbv,
};
