// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! オペコード表（map）経路の命令ディスパッチ本体（スカラー・制御・システム命令と 80287 転送）である。

use polyisa_guest_x86::Insn;
use polyisa_guest_x86::sem;
use polyisa_sem::Backend;

use super::map_simd::dispatch_map_simd;
use super::map_x87::dispatch_map_x87;

/// シフト群の操作。8086/8088 では /6 が undocumented な SETMO（全ビット
/// 1 を書き込む）になる。80186 以降は SHL の別名。
fn grp2_op(d: &polyisa_guest_x86::MapDec, mode: u8, feats: u128) -> polyisa_guest_x86::sem_ea::Sh {
    use polyisa_guest_x86::sem_ea::Sh;
    if mode == 16 && feats & polyisa_guest_x86::FEAT_I186 == 0 && (d.modrm >> 3) & 7 == 6 {
        Sh::Setmo
    } else {
        Sh::Shl
    }
}

/// IN/OUT の DX ポート番号（下位 16 ビット）。
fn dx_port<B: Backend>(b: &mut B) -> B::V<polyisa_sem::W64> {
    use polyisa_sem::{W32, W64};
    let dx: B::V<W32> = b.get(polyisa_guest_x86::sem::Gpr(2).state());
    let m = b.konst::<W32>(0xFFFF);
    let d16 = b.and::<W32>(dx, m);
    b.zext::<W32, W64>(d16)
}

/// EMMS/FEMMS 以外に MMX 状態遷移を起こす命令。P/Q operand を持つ
/// MMX/3DNow! 形と、MMX レジスタを読み書きする SSE 混在形を含める。
fn is_mmx_nonemms(insn: Insn) -> bool {
    use Insn::*;
    matches!(
        insn,
        Cvttps2piPvWv
            | Cvttpd2piPvWv
            | Cvtps2piPvWv
            | Cvtpd2piPvWv
            | Cvtpi2psXvQv
            | Cvtpi2pdXvQv
            | Movdq2qPvXv
            | Movq2dqXvQv
            | PsrlwQvIb
            | PsrawQvIb
            | PsllwQvIb
            | PsrldQvIb
            | PsradQvIb
            | PslldQvIb
            | PsrlqQvIb
            | PsllqQvIb
            | PunpcklbwPvQv
            | PunpcklwdPvQv
            | PunpckldqPvQv
            | PacksswbPvQv
            | PcmpgtbPvQv
            | PcmpgtwPvQv
            | PcmpgtdPvQv
            | PackuswbPvQv
            | PunpckhbwPvQv
            | PunpckhwdPvQv
            | PunpckhdqPvQv
            | PackssdwPvQv
            | PcmpeqbPvQv
            | PcmpeqwPvQv
            | PcmpeqdPvQv
            | PsrlwPvQv
            | PsrldPvQv
            | PsrlqPvQv
            | PaddqPvQv
            | PmullwPvQv
            | PsubusbPvQv
            | PsubuswPvQv
            | PminubPvQv
            | PandPvQv
            | PaddusbPvQv
            | PadduswPvQv
            | PmaxubPvQv
            | PandnPvQv
            | PavgbPvQv
            | PsrawPvQv
            | PsradPvQv
            | PavgwPvQv
            | PmulhuwPvQv
            | PmulhwPvQv
            | PsubsbPvQv
            | PsubswPvQv
            | PminswPvQv
            | PorPvQv
            | PaddsbPvQv
            | PaddswPvQv
            | PmaxswPvQv
            | PxorPvQv
            | PsllwPvQv
            | PslldPvQv
            | PsllqPvQv
            | PmuludqPvQv
            | PmaddwdPvQv
            | PsadbwPvQv
            | PsubbPvQv
            | PsubwPvQv
            | PsubdPvQv
            | PsubqPvQv
            | PaddbPvQv
            | PaddwPvQv
            | PadddPvQv
            | MovdPvEv
            | MovdEvPv
            | MovqPvQv
            | MovqQvPv
            | PshufwPvQvIb
            | PinsrwPvEwIb
            | PextrwGvPvIb
            | PmovmskbGvQv
            | MovntqQvPv
            | MaskmovqPvQv
            | PshufbPvQv
            | PhaddwPvQv
            | PhadddPvQv
            | PhaddswPvQv
            | PmaddubswPvQv
            | PhsubwPvQv
            | PhsubdPvQv
            | PhsubswPvQv
            | PsignbPvQv
            | PsignwPvQv
            | PsigndPvQv
            | PmulhrswPvQv
            | PabsbPvQv
            | PabswPvQv
            | PabsdPvQv
            | Pi2fdPqQq
            | Pf2idPqQq
            | PfnaccPqQq
            | PfpnaccPqQq
            | PfcmpgePqQq
            | PfminPqQq
            | PfrcpPqQq
            | PfrsqrtPqQq
            | PfsubPqQq
            | PfaddPqQq
            | PfcmpgtPqQq
            | PfmaxPqQq
            | Pfrcpit1PqQq
            | Pfrsqit1PqQq
            | PfsubrPqQq
            | PfaccPqQq
            | PfcmpeqPqQq
            | PfmulPqQq
            | Pfrcpit2PqQq
            | PmulhrwPqQq
            | PavgusbPqQq
            | Pi2fwPqQq
            | Pf2iwPqQq
            | PswapdPqQq
    )
}

/// 実行が MMX レジスタへ書いたときの物理スロット。メモリ出力や
/// MMX を読むだけの命令では None。
fn mmx_written_slot(insn: Insn, modrm: u8) -> Option<usize> {
    use Insn::*;
    if matches!(
        insn,
        MovdEvPv
            | PextrwGvPvIb
            | PmovmskbGvQv
            | MovntqQvPv
            | MaskmovqPvQv
            | Movq2dqXvQv
            | Cvtpi2psXvQv
            | Cvtpi2pdXvQv
    ) {
        return None;
    }
    if matches!(insn, MovqQvPv) {
        return (modrm >= 0xC0).then_some(usize::from(modrm & 7));
    }
    if matches!(
        insn,
        PsrlwQvIb
            | PsrawQvIb
            | PsllwQvIb
            | PsrldQvIb
            | PsradQvIb
            | PslldQvIb
            | PsrlqQvIb
            | PsllqQvIb
    ) {
        return Some(usize::from(modrm & 7));
    }
    Some(usize::from((modrm >> 3) & 7))
}

/// last instruction pointer を変えない x87 control instruction を判別する。
/// SDM Vol.1 8.1.8 の一覧に基づく。FNOP/FFREE/FINCSTP/FDECSTP は
/// 機能分類上の control でも、この一覧にはなく last pointer を更新する。
fn is_x87_control(opcode: u8, modrm: u8) -> bool {
    if modrm < 0xC0 {
        let r = (modrm >> 3) & 7;
        return match opcode {
            // FLDENV/FLDCW/FNSTENV/FNSTCW
            0xD9 => matches!(r, 4..=7),
            // FRSTOR/FNSAVE/FNSTSW
            0xDD => matches!(r, 4 | 6 | 7),
            _ => false,
        };
    }
    match opcode {
        // FNCLEX、FNINIT
        0xDB => matches!(modrm, 0xE2 | 0xE3),
        // FNSTSW AX
        0xDF => modrm == 0xE0,
        _ => false,
    }
}

/// x87 メモリオペランドのデータセレクタ。明示 override を優先し、
/// なければ BP/SP 系アクセスは SS、それ以外は DS とする。
fn x87_fds_index(d: &polyisa_guest_x86::MapDec, seg_ss: bool) -> u8 {
    match d.seg {
        0x26 => 0,
        0x2E => 1,
        0x36 => 2,
        0x3E => 3,
        0x64 => 4,
        0x65 => 5,
        _ => {
            if seg_ss || polyisa_guest_x86::decode::ea_uses_ss(d) {
                2
            } else {
                3
            }
        }
    }
}

/// 真偽値の和。Backend の bool は opaque なので W32 経由で組み立てる。
fn bor_bool<B: Backend>(b: &mut B, x: B::B, y: B::B) -> B::B {
    use polyisa_sem::{Cmp, W32};
    let one = b.konst::<W32>(1);
    let zero = b.konst::<W32>(0);
    let a = b.select::<W32>(x, one, zero);
    let c = b.select::<W32>(y, one, zero);
    let s = b.or::<W32>(a, c);
    b.cmp::<W32>(Cmp::Ne, s, zero)
}

/// 成功した non-control x87 命令の FIP/FCS/FOP と、メモリ形では
/// FDP/FDS を記録する。FOP は low 3 bits of the first opcode byte と
/// 第 2 バイト（通常 ModRM）を連結した 11 ビット。
fn x87_record_last<B: Backend>(
    b: &mut B,
    d: &polyisa_guest_x86::MapDec,
    eip: u32,
    fdp_offset: Option<B::V<polyisa_sem::W64>>,
    fds_index: u8,
    fsw_before: B::V<polyisa_sem::W16>,
) {
    use polyisa_sem::{Cmp, W16, W64};
    let ip = b.konst::<W64>(u64::from(eip));
    b.set(polyisa_guest_x86::sem::fip_ref(), ip);
    let cs: B::V<W16> = b.get(polyisa_guest_x86::sem::sreg_ref(1));
    b.set(polyisa_guest_x86::sem::fcs_ref(), cs);
    // FOP は通常、unmasked exception を新たに発生させた non-control 命令だけが
    // 更新する。IA32_MISC_ENABLE bit2 の fopcode compatibility mode では、
    // 例外の有無に関係なく成功した non-control 命令ごとに更新する。
    let fsw_after: B::V<W16> = b.get(polyisa_guest_x86::sem::fsw_ref());
    let not_before = b.not::<W16>(fsw_before);
    let raised = b.and::<W16>(fsw_after, not_before);
    let fcw: B::V<W16> = b.get(polyisa_guest_x86::sem::fcw_ref());
    let not_fcw = b.not::<W16>(fcw);
    let unmasked = b.and::<W16>(raised, not_fcw);
    let exc_mask = b.konst::<W16>(0x3f);
    let unmasked = b.and::<W16>(unmasked, exc_mask);
    let z16 = b.konst::<W16>(0);
    let exception_update = b.cmp::<W16>(Cmp::Ne, unmasked, z16);
    let misc: B::V<W64> = b.get(polyisa_guest_x86::sem::misc_enable_ref());
    let compat_bit = b.konst::<W64>(4);
    let compat_masked = b.and::<W64>(misc, compat_bit);
    let z64 = b.konst::<W64>(0);
    let compat = b.cmp::<W64>(Cmp::Ne, compat_masked, z64);
    let update_fop = bor_bool(b, exception_update, compat);
    let fopv = (u16::from(d.opcode & 7) << 8) | u16::from(d.modrm);
    let fop_new = b.konst::<W16>(fopv);
    let fop_old: B::V<W16> = b.get(polyisa_guest_x86::sem::fop_ref());
    let fop = b.select::<W16>(update_fop, fop_new, fop_old);
    b.set(polyisa_guest_x86::sem::fop_ref(), fop);
    if let Some(off) = fdp_offset {
        b.set(polyisa_guest_x86::sem::fdp_ref(), off);
        let fds: B::V<W16> = b.get(polyisa_guest_x86::sem::sreg_ref(fds_index));
        b.set(polyisa_guest_x86::sem::fds_ref(), fds);
    }
}

/// map 実行が成功した MMX 命令へ、TOP/tag/写込先 exponent の
/// x87 状態遷移を適用する。フォールト・未移行では適用しない。
#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_map<B: Backend>(
    b: &mut B,
    d: &polyisa_guest_x86::MapDec,
    eip: u32,
    next_rip: u64,
    seg: u64,
    seg_ss: bool,
    sseg: u64,
    es: u64,
    mode: u8,
    feats: u128,
) -> Result<bool, B::Exit> {
    let track_x87 = (0xD8..=0xDF).contains(&d.opcode) && !is_x87_control(d.opcode, d.modrm);
    let fdp_offset = if track_x87 && d.has_modrm && d.modrm < 0xC0 {
        match polyisa_guest_x86::decode::rm_of(b, d, next_rip, seg, seg_ss, mode == 16) {
            polyisa_guest_x86::decode::Rm::Mem { a, .. } => {
                if seg == 0 {
                    Some(a)
                } else {
                    let sb = b.konst::<polyisa_sem::W64>(seg);
                    Some(b.sub::<polyisa_sem::W64>(a, sb))
                }
            }
            polyisa_guest_x86::decode::Rm::Reg(_) => None,
        }
    } else {
        None
    };
    let fsw_before = if track_x87 {
        Some(b.get::<polyisa_sem::W16>(polyisa_guest_x86::sem::fsw_ref()))
    } else {
        None
    };
    let done = dispatch_map_inner(b, d, eip, next_rip, seg, seg_ss, sseg, es, mode, feats)?;
    if done && track_x87 {
        x87_record_last(
            b,
            d,
            eip,
            fdp_offset,
            x87_fds_index(d, seg_ss),
            fsw_before.expect("x87 tracking captures fsw"),
        );
    }
    let uses_mm_register =
        !matches!(d.insn, Insn::Cvtpi2psXvQv | Insn::Cvtpi2pdXvQv) || d.modrm >= 0xC0;
    if done && is_mmx_nonemms(d.insn) && uses_mm_register {
        polyisa_guest_x86::sem_ea::mmx_entry(b);
        if let Some(slot) = mmx_written_slot(d.insn, d.modrm) {
            polyisa_guest_x86::sem_ea::mmx_written(b, slot);
        }
    }
    Ok(done)
}

/// map デコード結果を実行する。`Ok(true)` は実行済み、`Ok(false)` は
/// 未移行で、呼び出し側が旧デコード経路へフォールバックする。
// Ref: SPEC-X86-INTEL-SDM (v093).
#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
fn dispatch_map_inner<B: Backend>(
    b: &mut B,
    d: &polyisa_guest_x86::MapDec,
    eip: u32,
    next_rip: u64,
    seg: u64,
    seg_ss: bool,
    sseg: u64,
    es: u64,
    mode: u8,
    feats: u128,
) -> Result<bool, B::Exit> {
    let m64 = mode == 64;
    let sa = mode;
    if mode == 16 && (0xD8..=0xDF).contains(&d.opcode) {
        // 80286 以降で FPU がなければ ESC は #NM（実モードは IVT 7 へ）。
        if feats & polyisa_guest_x86::FEAT_I286 != 0 && feats & polyisa_guest_x86::FEAT_FPU == 0 {
            return sem_ea::int_real(b, eip, 0, 7, sa, sseg).map(|_| true);
        }
        if feats & polyisa_guest_x86::FEAT_I286 == 0 {
            // 8088 に 8087 は付いていない。ESC は建築状態を変えずに
            // 次の命令へ進む（バス上の ModRM 評価・ダミー読みは
            // 建築状態に現れない）。
            return Ok(true);
        }
        // i286+FPU は落下して FPU 意味論を実行する。成功時に
        // 80287 へのバス転送プロトコルを emit する（末尾の npx 参照）。
    }
    // マスクされていない x87 例外は、それを起こした命令ではなく
    // 次の x87 命令で #MF となる。FNCLEX/FNINIT/FNST* などの
    // no-wait 制御命令は例外を処理するため配送対象から外す。FNOP は
    // last-pointer 上は non-control だが wait する通常命令なので除外しない。
    if (0xD8..=0xDF).contains(&d.opcode) {
        let rmreg = (d.modrm >> 3) & 7;
        let no_wait = match d.opcode {
            0xD9 => d.modrm < 0xC0 && matches!(rmreg, 6 | 7),
            0xDB => matches!(d.modrm, 0xE2 | 0xE3),
            0xDD => d.modrm < 0xC0 && matches!(rmreg, 6 | 7),
            0xDF => d.modrm == 0xE0,
            _ => false,
        };
        if !no_wait {
            let has_pending = sem_ea::x87_has_unmasked_pending(b);
            if mode == 16 {
                b.if_then(has_pending, |b| sem_ea::fp_exception_real(b))?;
            } else {
                b.if_then(has_pending, |b| sem_ea::fp_exception(b, eip))?;
            }
        }
    }
    // MMX 命令も x87 例外の配送点である。EMMS/FEMMS を含め、
    // 保留中の unmasked x87 exception があるときは MMX 状態遷移や
    // 実効より先に #MF へ進む。
    if is_mmx_nonemms(d.insn) || matches!(d.insn, Insn::Emms | Insn::Femms) {
        let has_pending = sem_ea::x87_has_unmasked_pending(b);
        if mode == 16 {
            b.if_then(has_pending, |b| sem_ea::fp_exception_real(b))?;
        } else {
            b.if_then(has_pending, |b| sem_ea::fp_exception(b, eip))?;
        }
    }
    // 80286+80287 の ESC は実行成功時にポート F8/FC へ命令語と文脈
    // を転送する。オペランドの限界例外は転送に先行する（SST 80286
    // 実測でフォルト時はポートが無条件に書かれない）ので emit は
    // 実行後に行う。
    let npx = mode == 16
        && (0xD8..=0xDF).contains(&d.opcode)
        && feats & polyisa_guest_x86::FEAT_I286 != 0
        && feats & polyisa_guest_x86::FEAT_FPU != 0;
    use polyisa_guest_x86::decode::{self, Hw, Rm};
    use polyisa_guest_x86::sem::{Gpr, eflags_ref};
    use polyisa_guest_x86::sem_ea::{self, Alu, Sh, ShiftCnt, Src};
    use polyisa_sem::{Cmp, W8, W16, W32, W64};
    const EAX: Gpr = Gpr(0);
    // APX の REX2/EVEX.map4 形は XCR0[19]=1 で OS が EGPR 状態を
    // 有効化しているときだけ実行できる。未許可では命令・接頭辞は
    // #UD。64 ビットモード以外ではそもそもデコードされない。
    if d.rex2_seen || (d.evex && d.vex_map == 4) {
        let x0: B::V<W64> = b.get(polyisa_guest_x86::sem::xcr0_ref());
        let bit = b.konst::<W64>(1u64 << 19);
        let v = b.and::<W64>(x0, bit);
        let z = b.konst::<W64>(0);
        let enabled = b.cmp::<W64>(Cmp::Ne, v, z);
        b.if_then_else(enabled, |_| Ok(()), |b| sem_ea::undefined(b, eip))?;
    }
    // EVEX のベクトル命令（map4=APX を除く）は XCR0[2:1]=11（SSE+AVX）
    // と XCR0[7:5]=111（opmask/zmm）の両方が許可されているときだけ実行
    // できる。未許可では #UD。VEX 命令は GPR 系（BMI）が状態を要しない
    // ため一括では判定できず、既知の残件とする。
    if d.evex && d.vex_map != 4 {
        let x0: B::V<W64> = b.get(polyisa_guest_x86::sem::xcr0_ref());
        let need = b.konst::<W64>(0xe6u64);
        let v = b.and::<W64>(x0, need);
        let enabled = b.cmp::<W64>(Cmp::Eq, v, need);
        b.if_then_else(enabled, |_| Ok(()), |b| sem_ea::undefined(b, eip))?;
    }
    let w = d.osize;
    // VEX の GPR 演算（BMI 系）の被演算子幅。64 ビットモードでは
    // VEX.W（`d.rex` bit3 に畳み込み済み）で 32/64、他モードは常に 32。
    // pp=66 で `d.p66` が立つと osize が 16 になるので osize は使えない。
    let vw = if d.rex & 8 != 0 { 64 } else { 32 };
    // PUSH/POP/CALL/RET は 64ビットモードで既定 64（66 で 16）。m64 以外は
    // osize と同じ扱い。
    let sw = if m64 && !d.p66 { 64 } else { w };
    let reg = decode::reg(d);
    // Ea 被演算子（ModRM が無い命令は modrm=0 で mem 誤認するので
    // has_modrm で守る）。
    let ea = if d.has_modrm {
        decode::rm_of(b, d, next_rip, seg, seg_ss, mode == 16)
    } else {
        Rm::Reg(Gpr(0))
    };
    // Iz は osize 64 で imm32 の符号拡張。
    let iz = if w == 64 {
        d.imm as u32 as i32 as i64 as u64
    } else {
        d.imm
    };
    let ib8 = d.imm as u8 as i8 as i64 as u64;
    // Jcc（0F 8x 系）の分岐基準。386 では `66 0F 8x rel32` でも
    // 接頭辞込みの全命令長が基準になる（SST 80386 実測）。
    let jz_len = u32::from(d.len);
    // 被演算子を常に 64 ビット値として読む補助。
    fn rd_any<B: Backend>(
        b: &mut B,
        w: u8,
        rm: &Rm<B::V<W64>>,
        d: &polyisa_guest_x86::MapDec,
    ) -> Result<B::V<W64>, B::Exit> {
        match w {
            8 => {
                let v = decode::rd::<B, W8>(b, rm, d)?;
                Ok(b.zext::<W8, W64>(v))
            }
            16 => {
                let v = decode::rd::<B, W16>(b, rm, d)?;
                Ok(b.zext::<W16, W64>(v))
            }
            64 => decode::rd::<B, W64>(b, rm, d),
            _ => {
                let v = decode::rd::<B, W32>(b, rm, d)?;
                Ok(b.zext::<W32, W64>(v))
            }
        }
    }
    fn wr_any<B: Backend>(
        b: &mut B,
        w: u8,
        rm: &Rm<B::V<W64>>,
        d: &polyisa_guest_x86::MapDec,
        v: B::V<W64>,
    ) -> Result<(), B::Exit> {
        match w {
            8 => {
                let v: B::V<W8> = b.trunc::<W64, W8>(v);
                decode::wr::<B, W8>(b, rm, d, v)
            }
            16 => {
                let v: B::V<W16> = b.trunc::<W64, W16>(v);
                decode::wr::<B, W16>(b, rm, d, v)
            }
            64 => decode::wr::<B, W64>(b, rm, d, v),
            _ => {
                let v: B::V<W32> = b.trunc::<W64, W32>(v);
                decode::wr::<B, W32>(b, rm, d, v)
            }
        }
    }
    fn gr64<B: Backend>(b: &mut B, g: Gpr, w: u8) -> B::V<W64> {
        match w {
            16 => {
                let v: B::V<W32> = b.get(g.state());
                let m = b.konst::<W32>(0xffff);
                let lo = b.and::<W32>(v, m);
                b.zext::<W32, W64>(lo)
            }
            64 => polyisa_guest_x86::sem::read64(b, g),
            _ => {
                let v: B::V<W32> = b.get(g.state());
                b.zext::<W32, W64>(v)
            }
        }
    }
    fn gr_sext64<B: Backend>(b: &mut B, g: Gpr, w: u8) -> B::V<W64> {
        match w {
            16 => {
                let v = decode::grd16(b, g);
                b.sext::<W16, W64>(v)
            }
            64 => decode::grd64(b, g),
            _ => {
                let v = decode::grd32(b, g);
                b.sext::<W32, W64>(v)
            }
        }
    }
    fn put64<B: Backend>(b: &mut B, g: Gpr, w: u8, v: B::V<W64>, d: &polyisa_guest_x86::MapDec) {
        match w {
            16 => {
                let v16: B::V<W16> = b.trunc::<W64, W16>(v);
                W16::put(b, g, d, v16);
            }
            64 => polyisa_guest_x86::sem::write64(b, g, v),
            _ => {
                let v32: B::V<W32> = b.trunc::<W64, W32>(v);
                W32::put(b, g, d, v32);
            }
        }
    }
    let _ = m64;
    let r: Result<bool, B::Exit> = 'arm: {
        let r: Result<(), B::Exit> = match d.insn {
            Insn::AddEbGb => sem_ea::alu(b, Alu::Add, 8, &ea, d, Src::Reg(reg)),
            Insn::AddEvGv => sem_ea::alu(b, Alu::Add, w, &ea, d, Src::Reg(reg)),
            Insn::AddGbEb => sem_ea::alu(b, Alu::Add, 8, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::AddGvEv => sem_ea::alu(b, Alu::Add, w, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::AddAlIb => sem_ea::alu(b, Alu::Add, 8, &Rm::Reg(EAX), d, Src::Imm(d.imm)),
            Insn::AddEaxIz => sem_ea::alu(b, Alu::Add, w, &Rm::Reg(EAX), d, Src::Imm(iz)),
            Insn::AddEbIb => sem_ea::alu(b, Alu::Add, 8, &ea, d, Src::Imm(d.imm)),
            Insn::AddEvIz => sem_ea::alu(b, Alu::Add, w, &ea, d, Src::Imm(iz)),
            Insn::AddEvIb => sem_ea::alu(b, Alu::Add, w, &ea, d, Src::Imm(ib8)),
            Insn::OrEbGb => sem_ea::alu(b, Alu::Or, 8, &ea, d, Src::Reg(reg)),
            Insn::OrEvGv => sem_ea::alu(b, Alu::Or, w, &ea, d, Src::Reg(reg)),
            Insn::OrGbEb => sem_ea::alu(b, Alu::Or, 8, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::OrGvEv => sem_ea::alu(b, Alu::Or, w, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::OrAlIb => sem_ea::alu(b, Alu::Or, 8, &Rm::Reg(EAX), d, Src::Imm(d.imm)),
            Insn::OrEaxIz => sem_ea::alu(b, Alu::Or, w, &Rm::Reg(EAX), d, Src::Imm(iz)),
            Insn::OrEbIb => sem_ea::alu(b, Alu::Or, 8, &ea, d, Src::Imm(d.imm)),
            Insn::OrEvIz => sem_ea::alu(b, Alu::Or, w, &ea, d, Src::Imm(iz)),
            Insn::OrEvIb => sem_ea::alu(b, Alu::Or, w, &ea, d, Src::Imm(ib8)),
            Insn::AdcEbGb => sem_ea::alu(b, Alu::Adc, 8, &ea, d, Src::Reg(reg)),
            Insn::AdcEvGv => sem_ea::alu(b, Alu::Adc, w, &ea, d, Src::Reg(reg)),
            Insn::AdcGbEb => sem_ea::alu(b, Alu::Adc, 8, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::AdcGvEv => sem_ea::alu(b, Alu::Adc, w, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::AdcAlIb => sem_ea::alu(b, Alu::Adc, 8, &Rm::Reg(EAX), d, Src::Imm(d.imm)),
            Insn::AdcEaxIz => sem_ea::alu(b, Alu::Adc, w, &Rm::Reg(EAX), d, Src::Imm(iz)),
            Insn::AdcEbIb => sem_ea::alu(b, Alu::Adc, 8, &ea, d, Src::Imm(d.imm)),
            Insn::AdcEvIz => sem_ea::alu(b, Alu::Adc, w, &ea, d, Src::Imm(iz)),
            Insn::AdcEvIb => sem_ea::alu(b, Alu::Adc, w, &ea, d, Src::Imm(ib8)),
            Insn::SbbEbGb => sem_ea::alu(b, Alu::Sbb, 8, &ea, d, Src::Reg(reg)),
            Insn::SbbEvGv => sem_ea::alu(b, Alu::Sbb, w, &ea, d, Src::Reg(reg)),
            Insn::SbbGbEb => sem_ea::alu(b, Alu::Sbb, 8, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::SbbGvEv => sem_ea::alu(b, Alu::Sbb, w, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::SbbAlIb => sem_ea::alu(b, Alu::Sbb, 8, &Rm::Reg(EAX), d, Src::Imm(d.imm)),
            Insn::SbbEaxIz => sem_ea::alu(b, Alu::Sbb, w, &Rm::Reg(EAX), d, Src::Imm(iz)),
            Insn::SbbEbIb => sem_ea::alu(b, Alu::Sbb, 8, &ea, d, Src::Imm(d.imm)),
            Insn::SbbEvIz => sem_ea::alu(b, Alu::Sbb, w, &ea, d, Src::Imm(iz)),
            Insn::SbbEvIb => sem_ea::alu(b, Alu::Sbb, w, &ea, d, Src::Imm(ib8)),
            Insn::AndEbGb => sem_ea::alu(b, Alu::And, 8, &ea, d, Src::Reg(reg)),
            Insn::AndEvGv => sem_ea::alu(b, Alu::And, w, &ea, d, Src::Reg(reg)),
            Insn::AndGbEb => sem_ea::alu(b, Alu::And, 8, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::AndGvEv => sem_ea::alu(b, Alu::And, w, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::AndAlIb => sem_ea::alu(b, Alu::And, 8, &Rm::Reg(EAX), d, Src::Imm(d.imm)),
            Insn::AndEaxIz => sem_ea::alu(b, Alu::And, w, &Rm::Reg(EAX), d, Src::Imm(iz)),
            Insn::AndEbIb => sem_ea::alu(b, Alu::And, 8, &ea, d, Src::Imm(d.imm)),
            Insn::AndEvIz => sem_ea::alu(b, Alu::And, w, &ea, d, Src::Imm(iz)),
            Insn::AndEvIb => sem_ea::alu(b, Alu::And, w, &ea, d, Src::Imm(ib8)),
            Insn::SubEbGb => sem_ea::alu(b, Alu::Sub, 8, &ea, d, Src::Reg(reg)),
            Insn::SubEvGv => sem_ea::alu(b, Alu::Sub, w, &ea, d, Src::Reg(reg)),
            Insn::SubGbEb => sem_ea::alu(b, Alu::Sub, 8, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::SubGvEv => sem_ea::alu(b, Alu::Sub, w, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::SubAlIb => sem_ea::alu(b, Alu::Sub, 8, &Rm::Reg(EAX), d, Src::Imm(d.imm)),
            Insn::SubEaxIz => sem_ea::alu(b, Alu::Sub, w, &Rm::Reg(EAX), d, Src::Imm(iz)),
            Insn::SubEbIb => sem_ea::alu(b, Alu::Sub, 8, &ea, d, Src::Imm(d.imm)),
            Insn::SubEvIz => sem_ea::alu(b, Alu::Sub, w, &ea, d, Src::Imm(iz)),
            Insn::SubEvIb => sem_ea::alu(b, Alu::Sub, w, &ea, d, Src::Imm(ib8)),
            Insn::XorEbGb => sem_ea::alu(b, Alu::Xor, 8, &ea, d, Src::Reg(reg)),
            Insn::XorEvGv => sem_ea::alu(b, Alu::Xor, w, &ea, d, Src::Reg(reg)),
            Insn::XorGbEb => sem_ea::alu(b, Alu::Xor, 8, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::XorGvEv => sem_ea::alu(b, Alu::Xor, w, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::XorAlIb => sem_ea::alu(b, Alu::Xor, 8, &Rm::Reg(EAX), d, Src::Imm(d.imm)),
            Insn::XorEaxIz => sem_ea::alu(b, Alu::Xor, w, &Rm::Reg(EAX), d, Src::Imm(iz)),
            Insn::XorEbIb => sem_ea::alu(b, Alu::Xor, 8, &ea, d, Src::Imm(d.imm)),
            Insn::XorEvIz => sem_ea::alu(b, Alu::Xor, w, &ea, d, Src::Imm(iz)),
            Insn::XorEvIb => sem_ea::alu(b, Alu::Xor, w, &ea, d, Src::Imm(ib8)),
            Insn::CcmpsccEbGb => sem_ea::ccmp(b, 8, &ea, d, Src::Reg(reg)),
            Insn::CcmpsccEvGv => sem_ea::ccmp(b, w, &ea, d, Src::Reg(reg)),
            Insn::CcmpsccGbEb => sem_ea::ccmp(b, 8, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::CcmpsccGvEv => sem_ea::ccmp(b, w, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::CcmpsccEbIb => sem_ea::ccmp(b, 8, &ea, d, Src::Imm(d.imm)),
            Insn::CcmpsccEvIz => sem_ea::ccmp(b, w, &ea, d, Src::Imm(iz)),
            Insn::CcmpsccEvIb => sem_ea::ccmp(b, w, &ea, d, Src::Imm(ib8)),
            Insn::CtestsccEbGb => sem_ea::ctest(b, 8, &ea, d, Src::Reg(reg)),
            Insn::CtestsccEvGv => sem_ea::ctest(b, w, &ea, d, Src::Reg(reg)),
            Insn::CtestsccEbI => sem_ea::ctest(b, 8, &ea, d, Src::Imm(d.imm)),
            Insn::CtestsccEvI => sem_ea::ctest(b, w, &ea, d, Src::Imm(iz)),
            Insn::CmpEbGb => sem_ea::alu(b, Alu::Cmp, 8, &ea, d, Src::Reg(reg)),
            Insn::CmpEvGv => sem_ea::alu(b, Alu::Cmp, w, &ea, d, Src::Reg(reg)),
            Insn::CmpGbEb => sem_ea::alu(b, Alu::Cmp, 8, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::CmpGvEv => sem_ea::alu(b, Alu::Cmp, w, &Rm::Reg(reg), d, Src::Ea(&ea)),
            Insn::CmpAlIb => sem_ea::alu(b, Alu::Cmp, 8, &Rm::Reg(EAX), d, Src::Imm(d.imm)),
            Insn::CmpEaxIz => sem_ea::alu(b, Alu::Cmp, w, &Rm::Reg(EAX), d, Src::Imm(iz)),
            Insn::CmpEbIb => sem_ea::alu(b, Alu::Cmp, 8, &ea, d, Src::Imm(d.imm)),
            Insn::CmpEvIz => sem_ea::alu(b, Alu::Cmp, w, &ea, d, Src::Imm(iz)),
            Insn::CmpEvIb => sem_ea::alu(b, Alu::Cmp, w, &ea, d, Src::Imm(ib8)),
            Insn::TestEbGb => sem_ea::test(b, 8, &ea, d, Src::Reg(reg)),
            Insn::TestEvGv => sem_ea::test(b, w, &ea, d, Src::Reg(reg)),
            Insn::TestAlIb => sem_ea::test(b, 8, &Rm::Reg(EAX), d, Src::Imm(d.imm)),
            Insn::TestEaxIz => sem_ea::test(b, w, &Rm::Reg(EAX), d, Src::Imm(iz)),
            Insn::TestEbI => sem_ea::test(b, 8, &ea, d, Src::Imm(d.imm)),
            Insn::TestEvI => sem_ea::test(b, w, &ea, d, Src::Imm(iz)),
            Insn::XchgEbGb => sem_ea::xchg(b, 8, &ea, d, reg),
            Insn::XchgEvGv => sem_ea::xchg(b, w, &ea, d, reg),
            Insn::XchgRvEax => {
                if decode::op_reg(d).0 == 0 && d.rex & 1 == 0 {
                    sem_ea::nop(b)
                } else {
                    let e = Rm::Reg(EAX);
                    sem_ea::xchg(b, w, &e, d, decode::op_reg(d))
                }
            }
            Insn::MovEbGb => sem_ea::mov_e(b, 8, &ea, d, Src::Reg(reg)),
            Insn::MovEvGv | Insn::MovntiEvGv => sem_ea::mov_e(b, w, &ea, d, Src::Reg(reg)),
            Insn::MovGbEb | Insn::MovrsGbEb => sem_ea::mov_r(b, 8, reg, &ea, d),
            Insn::MovGvEv | Insn::MovrsGvEv => sem_ea::mov_r(b, w, reg, &ea, d),
            Insn::MovEbIb => sem_ea::mov_e(b, 8, &ea, d, Src::Imm(d.imm)),
            Insn::MovEvIz => sem_ea::mov_e(b, w, &ea, d, Src::Imm(iz)),
            Insn::MovRbIb => sem_ea::mov_e(b, 8, &Rm::Reg(decode::op_reg(d)), d, Src::Imm(d.imm)),
            Insn::MovRvIv => sem_ea::mov_e(b, w, &Rm::Reg(decode::op_reg(d)), d, Src::Imm(d.imm)),
            Insn::LeaGvM => sem_ea::lea(b, w, reg, &ea, d.asize, seg, d),
            Insn::MovzxGvEb => sem_ea::movzx(b, w, 8, reg, &ea, d, false),
            Insn::MovzxGvEw => sem_ea::movzx(b, w, 16, reg, &ea, d, false),
            Insn::MovsxGvEb => sem_ea::movzx(b, w, 8, reg, &ea, d, true),
            Insn::MovsxGvEw => sem_ea::movzx(b, w, 16, reg, &ea, d, true),
            // ソース幅は Ez（16 ビット形では word、それ以外は dword）。
            Insn::MovsxdGvEz => {
                sem_ea::movzx(b, w, if w == 16 { 16 } else { 32 }, reg, &ea, d, true)
            }
            Insn::IncEb => sem_ea::incdec(b, true, 8, &ea, d),
            Insn::DecEb => sem_ea::incdec(b, false, 8, &ea, d),
            Insn::IncEv => sem_ea::incdec(b, true, w, &ea, d),
            Insn::DecEv => sem_ea::incdec(b, false, w, &ea, d),
            Insn::NotEb => sem_ea::not(b, 8, &ea, d),
            Insn::NotEv => sem_ea::not(b, w, &ea, d),
            Insn::NegEb => sem_ea::neg(b, 8, &ea, d),
            Insn::NegEv => sem_ea::neg(b, w, &ea, d),
            Insn::RolEbIb => sem_ea::shift(
                b,
                Sh::Rol,
                8,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::RolEvIb => sem_ea::shift(
                b,
                Sh::Rol,
                w,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::RolEb1 => sem_ea::shift(b, Sh::Rol, 8, &ea, d, ShiftCnt::One, mode == 16),
            Insn::RolEv1 => sem_ea::shift(b, Sh::Rol, w, &ea, d, ShiftCnt::One, mode == 16),
            Insn::RolEbCl => sem_ea::shift(b, Sh::Rol, 8, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::RolEvCl => sem_ea::shift(b, Sh::Rol, w, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::RorEbIb => sem_ea::shift(
                b,
                Sh::Ror,
                8,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::RorEvIb => sem_ea::shift(
                b,
                Sh::Ror,
                w,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::RorEb1 => sem_ea::shift(b, Sh::Ror, 8, &ea, d, ShiftCnt::One, mode == 16),
            Insn::RorEv1 => sem_ea::shift(b, Sh::Ror, w, &ea, d, ShiftCnt::One, mode == 16),
            Insn::RorEbCl => sem_ea::shift(b, Sh::Ror, 8, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::RorEvCl => sem_ea::shift(b, Sh::Ror, w, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::RclEbIb => sem_ea::shift(
                b,
                Sh::Rcl,
                8,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::RclEvIb => sem_ea::shift(
                b,
                Sh::Rcl,
                w,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::RclEb1 => sem_ea::shift(b, Sh::Rcl, 8, &ea, d, ShiftCnt::One, mode == 16),
            Insn::RclEv1 => sem_ea::shift(b, Sh::Rcl, w, &ea, d, ShiftCnt::One, mode == 16),
            Insn::RclEbCl => sem_ea::shift(b, Sh::Rcl, 8, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::RclEvCl => sem_ea::shift(b, Sh::Rcl, w, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::RcrEbIb => sem_ea::shift(
                b,
                Sh::Rcr,
                8,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::RcrEvIb => sem_ea::shift(
                b,
                Sh::Rcr,
                w,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::RcrEb1 => sem_ea::shift(b, Sh::Rcr, 8, &ea, d, ShiftCnt::One, mode == 16),
            Insn::RcrEv1 => sem_ea::shift(b, Sh::Rcr, w, &ea, d, ShiftCnt::One, mode == 16),
            Insn::RcrEbCl => sem_ea::shift(b, Sh::Rcr, 8, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::RcrEvCl => sem_ea::shift(b, Sh::Rcr, w, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::ShlEbIb => sem_ea::shift(
                b,
                grp2_op(d, mode, feats),
                8,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::ShlEvIb => sem_ea::shift(
                b,
                grp2_op(d, mode, feats),
                w,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::ShlEb1 => sem_ea::shift(
                b,
                grp2_op(d, mode, feats),
                8,
                &ea,
                d,
                ShiftCnt::One,
                mode == 16,
            ),
            Insn::ShlEv1 => sem_ea::shift(
                b,
                grp2_op(d, mode, feats),
                w,
                &ea,
                d,
                ShiftCnt::One,
                mode == 16,
            ),
            Insn::ShlEbCl => sem_ea::shift(
                b,
                grp2_op(d, mode, feats),
                8,
                &ea,
                d,
                ShiftCnt::Cl,
                mode == 16,
            ),
            Insn::ShlEvCl => sem_ea::shift(
                b,
                grp2_op(d, mode, feats),
                w,
                &ea,
                d,
                ShiftCnt::Cl,
                mode == 16,
            ),
            Insn::ShrEbIb => sem_ea::shift(
                b,
                Sh::Shr,
                8,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::ShrEvIb => sem_ea::shift(
                b,
                Sh::Shr,
                w,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::ShrEb1 => sem_ea::shift(b, Sh::Shr, 8, &ea, d, ShiftCnt::One, mode == 16),
            Insn::ShrEv1 => sem_ea::shift(b, Sh::Shr, w, &ea, d, ShiftCnt::One, mode == 16),
            Insn::ShrEbCl => sem_ea::shift(b, Sh::Shr, 8, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::ShrEvCl => sem_ea::shift(b, Sh::Shr, w, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::SarEbIb => sem_ea::shift(
                b,
                Sh::Sar,
                8,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::SarEvIb => sem_ea::shift(
                b,
                Sh::Sar,
                w,
                &ea,
                d,
                ShiftCnt::Imm(d.imm as u32),
                mode == 16,
            ),
            Insn::SarEb1 => sem_ea::shift(b, Sh::Sar, 8, &ea, d, ShiftCnt::One, mode == 16),
            Insn::SarEv1 => sem_ea::shift(b, Sh::Sar, w, &ea, d, ShiftCnt::One, mode == 16),
            Insn::SarEbCl => sem_ea::shift(b, Sh::Sar, 8, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::SarEvCl => sem_ea::shift(b, Sh::Sar, w, &ea, d, ShiftCnt::Cl, mode == 16),
            Insn::PushRv => {
                let r = decode::op_reg(d);
                let mut v = gr64(b, r, sw);
                // `push_sp` = post（8086/8088）ならデクリメント後の SP を積む。
                if b.param::<polyisa_guest_x86::PushSpParam>() == polyisa_guest_x86::PUSH_SP_POST
                    && r.0 == 4
                {
                    let sz = b.konst::<W64>(u64::from(sw / 8));
                    v = b.sub::<W64>(v, sz);
                }
                sem_ea::push_v(b, sw, v, sa, sseg)
            }
            Insn::PopRv => {
                let r = decode::op_reg(d);
                let v = sem_ea::pop_v(b, sw, sa, sseg)?;
                // 加算は宛先書き込みより先なので、POP rSP では積まれて
                // いた値の書き戻しが加算結果を上書きする（最終値は pop
                // された値）。
                put64(b, r, sw, v, d);
                Ok(())
            }
            Insn::PushIz => {
                // PUSH の既定は 64 ビットモードで 64。`w`（汎用の osize）は
                // 32 のままなので、imm32 はここで 64 ビットへ符号拡張する。
                let x = if sw == 64 {
                    d.imm as u32 as i32 as i64 as u64
                } else {
                    d.imm
                };
                let v = b.konst::<W64>(x);
                sem_ea::push_v(b, sw, v, sa, sseg)
            }
            Insn::PushIb => {
                let v = b.konst::<W64>(ib8);
                sem_ea::push_v(b, sw, v, sa, sseg)
            }
            Insn::PushEv => {
                let mut v = rd_any(b, sw, &ea, d)?;
                // `push_sp` = post なら mod=11, r/m=4 でもデクリメント後を積む。
                if b.param::<polyisa_guest_x86::PushSpParam>() == polyisa_guest_x86::PUSH_SP_POST
                    && let Rm::Reg(g) = &ea
                    && g.0 == 4
                {
                    let sz = b.konst::<W64>(u64::from(sw / 8));
                    v = b.sub::<W64>(v, sz);
                }
                sem_ea::push_v(b, sw, v, sa, sseg)
            }
            Insn::Push2Ev => sem_ea::push2(b, &ea, d, sa, sseg, false),
            Insn::Push2pEv => sem_ea::push2(b, &ea, d, sa, sseg, true),
            Insn::Pop2Ev => sem_ea::pop2(b, &ea, d, sa, sseg, false),
            Insn::Pop2pEv => sem_ea::pop2(b, &ea, d, sa, sseg, true),
            Insn::PopEv => {
                let sz = u64::from(sw / 8);
                // `pop [mem]` で EA が esp を参照するとき（a32 の SIB
                // base=esp）386 は SP 更新後の値で EA を計算する
                // （SST 80386 実測）。
                let rsp_base64 = mode == 64 && d.has_sib && (d.sib & 7) == 4 && d.rex & 1 == 0;
                let ea2 = if (mode == 16 && d.asize == 32 && (d.modrm & 7) == 4 && (d.sib & 7) == 4)
                    || rsp_base64
                {
                    match &ea {
                        Rm::Mem { a, wseg } => {
                            let inc = b.konst::<W64>(sz);
                            Some(Rm::Mem {
                                a: b.add::<W64>(*a, inc),
                                wseg: wseg.map(|(seg, off)| (seg, b.add::<W64>(off, inc))),
                            })
                        }
                        Rm::Reg(_) => None,
                    }
                } else {
                    None
                };
                let ea2 = ea2.as_ref().unwrap_or(&ea);
                // 80386 系は全アクセスの限界を事前検査する。スタック読み
                // 出しの検査がデストより先（#SS が勝つ。SST 80386 実測）。
                // デスト違反では SP の更新も残らない。
                if mode == 16
                    && b.param::<polyisa_guest_x86::FaultAtomicParam>()
                        == polyisa_guest_x86::FAULT_ATOMIC_ATOMIC
                {
                    if sa == 16 {
                        let cur: B::V<W32> = b.get(Gpr(4).state());
                        let m16 = b.konst::<W32>(0xFFFF);
                        let lo = b.and::<W32>(cur, m16);
                        let off = b.zext::<W32, W64>(lo);
                        decode::seg_limit_chk_n(b, off, sseg | decode::WSEG_SS, sz)?;
                    }
                    if let Rm::Mem {
                        wseg: Some((seg, off)),
                        ..
                    } = ea2
                    {
                        decode::seg_limit_chk_n(b, *off, *seg, sz)?;
                    }
                }
                let v = sem_ea::pop_v(b, sw, sa, sseg)?;
                // mod=11 で宛先が rSP でも、加算は宛先書き込みより先
                // なので積まれていた値を書き戻す（POP rSP と同じ）。
                wr_any(b, sw, ea2, d, v)
            }
            Insn::Pushf => {
                let f = b.get(eflags_ref());
                let mut v = if mode == 16 {
                    let f16: B::V<W16> = b.trunc::<W32, W16>(f);
                    b.zext::<W16, W64>(f16)
                } else if sw == 64 {
                    // PUSHFQ のイメージでは VM(bit17) と RF(bit16) を落とす。
                    let m = b.konst::<W32>(!0x3_0000u32);
                    let x = b.and::<W32>(f, m);
                    b.zext::<W32, W64>(x)
                } else {
                    b.zext::<W32, W64>(f)
                };
                // `flags_top` = ones（8086/8088）は bit12-15 を立てて積む。
                if mode == 16
                    && b.param::<polyisa_guest_x86::FlagsTopParam>()
                        == polyisa_guest_x86::FLAGS_TOP_ONES
                {
                    let hi = b.konst::<W64>(0xF000);
                    v = b.or::<W64>(v, hi);
                }
                sem_ea::push_v(b, sw, v, sa, sseg)
            }
            Insn::Popf => {
                let v = sem_ea::pop_v(b, sw, sa, sseg)?;
                let v32: B::V<W32> = b.trunc::<W64, W32>(v);
                let cur = b.get(eflags_ref());
                if mode == 16 {
                    // bit1=1、bit3/5=0。`flags_top` = ones（8086/8088）は
                    // bit12-15 も常に 1。zero（286 以降）はスタックの値。
                    let m = b.konst::<W32>(0x0FD5);
                    let low = b.and::<W32>(v32, m);
                    let forced = if b.param::<polyisa_guest_x86::FlagsTopParam>()
                        == polyisa_guest_x86::FLAGS_TOP_ONES
                    {
                        0xF002
                    } else {
                        0x0002
                    };
                    let forced = b.konst::<W32>(forced);
                    let low = b.or::<W32>(low, forced);
                    let him = b.konst::<W32>(0xFFFF_0000);
                    let hi = b.and::<W32>(cur, him);
                    let merged = b.or::<W32>(hi, low);
                    b.set(eflags_ref(), merged);
                } else {
                    // CPL=3（hosted user）では IOPL/VIP/VIF/VM/reserved は
                    // 保ち、RF は 0 になる。IF は IOPL=3 のときだけ更新する。
                    // operand64 では ID/AC/NT/OF/DF/TF と 6 旗が更新対象、
                    // operand16 では下位 16 ビット内の NT/OF/DF/TF/IF と 6 旗。
                    let upd = if sw == 64 { 0x24_4dd5u32 } else { 0x4dd5u32 };
                    let iom = b.konst::<W32>(0x3000);
                    let io = b.and::<W32>(cur, iom);
                    let eq = b.cmp::<W32>(Cmp::Eq, io, iom);
                    let yes = b.konst::<W32>(0x200);
                    let no = b.konst::<W32>(0);
                    let im = b.select::<W32>(eq, yes, no);
                    let um = b.konst::<W32>(upd);
                    let mut taken = b.and::<W32>(v32, um);
                    let vi = b.and::<W32>(v32, im);
                    taken = b.or::<W32>(taken, vi);
                    // reserved を含む非更新ビットは現在値を使う。RF(bit16)は
                    // 明示的に 0。IF は更新が許されない場合に現在値を残す。
                    let nifm = b.xor::<W32>(im, yes);
                    let ci = b.and::<W32>(cur, nifm);
                    let km = b.konst::<W32>(!(upd | 0x1_0200u32));
                    let keep0 = b.and::<W32>(cur, km);
                    let keep = b.or::<W32>(keep0, ci);
                    let merged = b.or::<W32>(keep, taken);
                    b.set(eflags_ref(), merged);
                }
                Ok(())
            }
            Insn::JoJb => sem_ea::jcc(b, 0, eip, u32::from(d.len), d.rel),
            Insn::JoJz => sem_ea::jcc(b, 0, eip, jz_len, d.rel),
            Insn::SetjoEb => sem_ea::setcc(b, 0, &ea, d),
            Insn::CmovjoGvEv => sem_ea::cmov(b, 0, w, reg, &ea, d),
            Insn::JnoJb => sem_ea::jcc(b, 1, eip, u32::from(d.len), d.rel),
            Insn::JnoJz => sem_ea::jcc(b, 1, eip, jz_len, d.rel),
            Insn::SetjnoEb => sem_ea::setcc(b, 1, &ea, d),
            Insn::CmovjnoGvEv => sem_ea::cmov(b, 1, w, reg, &ea, d),
            Insn::JbJb => sem_ea::jcc(b, 2, eip, u32::from(d.len), d.rel),
            Insn::JbJz => sem_ea::jcc(b, 2, eip, jz_len, d.rel),
            Insn::SetjbEb => sem_ea::setcc(b, 2, &ea, d),
            Insn::CmovjbGvEv => sem_ea::cmov(b, 2, w, reg, &ea, d),
            Insn::JaeJb => sem_ea::jcc(b, 3, eip, u32::from(d.len), d.rel),
            Insn::JaeJz => sem_ea::jcc(b, 3, eip, jz_len, d.rel),
            Insn::SetjaeEb => sem_ea::setcc(b, 3, &ea, d),
            Insn::CmovjaeGvEv => sem_ea::cmov(b, 3, w, reg, &ea, d),
            Insn::JeJb => sem_ea::jcc(b, 4, eip, u32::from(d.len), d.rel),
            Insn::JeJz => sem_ea::jcc(b, 4, eip, jz_len, d.rel),
            Insn::SetjeEb => sem_ea::setcc(b, 4, &ea, d),
            Insn::CmovjeGvEv => sem_ea::cmov(b, 4, w, reg, &ea, d),
            Insn::JneJb => sem_ea::jcc(b, 5, eip, u32::from(d.len), d.rel),
            Insn::JneJz => sem_ea::jcc(b, 5, eip, jz_len, d.rel),
            Insn::SetjneEb => sem_ea::setcc(b, 5, &ea, d),
            Insn::CmovjneGvEv => sem_ea::cmov(b, 5, w, reg, &ea, d),
            Insn::JbeJb => sem_ea::jcc(b, 6, eip, u32::from(d.len), d.rel),
            Insn::JbeJz => sem_ea::jcc(b, 6, eip, jz_len, d.rel),
            Insn::SetjbeEb => sem_ea::setcc(b, 6, &ea, d),
            Insn::CmovjbeGvEv => sem_ea::cmov(b, 6, w, reg, &ea, d),
            Insn::JaJb => sem_ea::jcc(b, 7, eip, u32::from(d.len), d.rel),
            Insn::JaJz => sem_ea::jcc(b, 7, eip, jz_len, d.rel),
            Insn::SetjaEb => sem_ea::setcc(b, 7, &ea, d),
            Insn::CmovjaGvEv => sem_ea::cmov(b, 7, w, reg, &ea, d),
            Insn::JsJb => sem_ea::jcc(b, 8, eip, u32::from(d.len), d.rel),
            Insn::JsJz => sem_ea::jcc(b, 8, eip, jz_len, d.rel),
            Insn::SetjsEb => sem_ea::setcc(b, 8, &ea, d),
            Insn::CmovjsGvEv => sem_ea::cmov(b, 8, w, reg, &ea, d),
            Insn::JnsJb => sem_ea::jcc(b, 9, eip, u32::from(d.len), d.rel),
            Insn::JnsJz => sem_ea::jcc(b, 9, eip, jz_len, d.rel),
            Insn::SetjnsEb => sem_ea::setcc(b, 9, &ea, d),
            Insn::CmovjnsGvEv => sem_ea::cmov(b, 9, w, reg, &ea, d),
            Insn::JpJb => sem_ea::jcc(b, 10, eip, u32::from(d.len), d.rel),
            Insn::JpJz => sem_ea::jcc(b, 10, eip, jz_len, d.rel),
            Insn::SetjpEb => sem_ea::setcc(b, 10, &ea, d),
            Insn::CmovjpGvEv => sem_ea::cmov(b, 10, w, reg, &ea, d),
            Insn::JnpJb => sem_ea::jcc(b, 11, eip, u32::from(d.len), d.rel),
            Insn::JnpJz => sem_ea::jcc(b, 11, eip, jz_len, d.rel),
            Insn::SetjnpEb => sem_ea::setcc(b, 11, &ea, d),
            Insn::CmovjnpGvEv => sem_ea::cmov(b, 11, w, reg, &ea, d),
            Insn::JlJb => sem_ea::jcc(b, 12, eip, u32::from(d.len), d.rel),
            Insn::JlJz => sem_ea::jcc(b, 12, eip, jz_len, d.rel),
            Insn::SetjlEb => sem_ea::setcc(b, 12, &ea, d),
            Insn::CmovjlGvEv => sem_ea::cmov(b, 12, w, reg, &ea, d),
            Insn::JgeJb => sem_ea::jcc(b, 13, eip, u32::from(d.len), d.rel),
            Insn::JgeJz => sem_ea::jcc(b, 13, eip, jz_len, d.rel),
            Insn::SetjgeEb => sem_ea::setcc(b, 13, &ea, d),
            Insn::CmovjgeGvEv => sem_ea::cmov(b, 13, w, reg, &ea, d),
            Insn::JleJb => sem_ea::jcc(b, 14, eip, u32::from(d.len), d.rel),
            Insn::JleJz => sem_ea::jcc(b, 14, eip, jz_len, d.rel),
            Insn::SetjleEb => sem_ea::setcc(b, 14, &ea, d),
            Insn::CmovjleGvEv => sem_ea::cmov(b, 14, w, reg, &ea, d),
            Insn::JgJb => sem_ea::jcc(b, 15, eip, u32::from(d.len), d.rel),
            Insn::JgJz => sem_ea::jcc(b, 15, eip, jz_len, d.rel),
            Insn::SetjgEb => sem_ea::setcc(b, 15, &ea, d),
            Insn::CmovjgGvEv => sem_ea::cmov(b, 15, w, reg, &ea, d),
            Insn::CallJz => sem_ea::call_rel(b, eip, u32::from(d.len), d.rel, sw, sa, sseg),
            Insn::JmpJz => sem_ea::jmp_rel(b, eip, u32::from(d.len), d.rel),
            Insn::JmpJb => sem_ea::jmp_rel(b, eip, u32::from(d.len), d.rel),
            Insn::Ret => sem_ea::ret(b, sw, 0, sa, sseg),
            Insn::RetIw => sem_ea::ret(b, sw, d.imm as u16, sa, sseg),
            Insn::Retf => {
                if mode != 16 {
                    return Ok(false);
                }
                sem_ea::retf(b, sw, 0, sa, sseg)
            }
            Insn::RetfIw => {
                if mode != 16 {
                    return Ok(false);
                }
                sem_ea::retf(b, sw, d.imm as u16, sa, sseg)
            }
            Insn::CallfAp => {
                if mode != 16 {
                    return Ok(false);
                }
                sem_ea::callf_ptr(b, sw, d.imm, d.imm2, eip, u32::from(d.len), sa, sseg)
            }
            Insn::JmpfAp => {
                if mode != 16 {
                    return Ok(false);
                }
                sem_ea::jmpf_ptr(b, d.imm, d.imm2)
            }
            Insn::CallfRm => {
                if mode != 16 {
                    return Ok(false);
                }
                sem_ea::far_rm(b, w, &ea, true, eip, u32::from(d.len), sa, sseg)
            }
            Insn::JmpfRm => {
                if mode != 16 {
                    return Ok(false);
                }
                sem_ea::far_rm(b, w, &ea, false, eip, u32::from(d.len), sa, sseg)
            }
            Insn::Iret => {
                if mode != 16 {
                    return Ok(false);
                }
                sem_ea::iret_real(b, sw, sa, sseg)
            }
            Insn::Into => {
                if mode != 16 {
                    return Ok(false);
                }
                sem_ea::into_real(b, eip, u32::from(d.len), sa, sseg)
            }
            Insn::CallEv => sem_ea::call_rm(b, sw, &ea, d, eip, u32::from(d.len), sa, sseg),
            Insn::JmpEv => sem_ea::jmp_rm(b, sw, &ea, d, sa),
            Insn::Leave => {
                // SDM: SP←BP は StackAddressSize、pop は OperandSize。
                if sa == 16 {
                    // 80286 実測: pop が限界例外を起こすと SP:=BP は
                    // コミットされず、例外フレームは元の SP に積まれる。
                    let p = sem_ea::leave16(b, sw, sseg)?;
                    put64(b, Gpr(5), sw, p, d);
                } else {
                    let bp = Gpr(5);
                    let v = gr64(b, bp, sa);
                    put64(b, Gpr(4), sa, v, d);
                    let p = sem_ea::pop_v(b, sw, sa, sseg)?;
                    put64(b, bp, sw, p, d);
                }
                Ok(())
            }
            Insn::Cwde => sem_ea::cwde(b, w, d),
            Insn::Cdq => sem_ea::cdq(b, w),
            Insn::Sahf => sem_ea::sahf(b),
            Insn::Lahf => sem_ea::lahf(b),
            Insn::Daa => sem_ea::daa(b),
            Insn::Das => sem_ea::das(b),
            Insn::Aaa => sem_ea::aaa_aas(b, false),
            Insn::Aas => sem_ea::aaa_aas(b, true),
            Insn::Salc => sem_ea::salc(b),
            Insn::AamIb => sem_ea::aam(b, d.imm as u8, eip, u32::from(d.len), sa, sseg, mode),
            Insn::AadIb => sem_ea::aad(b, d.imm as u8),
            Insn::LesGvMp => sem_ea::load_far(b, w, d, &ea, 0),
            Insn::LdsGvMp => sem_ea::load_far(b, w, d, &ea, 3),
            // LSS/LFS/LGS の mod=3 形は #UD（SST 80386 実測）。
            Insn::LssGvMp | Insn::LfsGvMp | Insn::LgsGvMp => {
                if matches!(ea, decode::Rm::Reg(_)) {
                    if mode == 16 {
                        return sem_ea::int_real(b, eip, 0, 6, sa, sseg).map(|_| true);
                    }
                    return sem_ea::trap(b, eip, 0x06).map(|_| true);
                }
                let s = match d.insn {
                    Insn::LssGvMp => 2,
                    Insn::LfsGvMp => 4,
                    _ => 5,
                };
                sem_ea::load_far(b, w, d, &ea, s)
            }
            Insn::Cmc => sem_ea::flagop(b, 0x1, 2),
            Insn::Clc => sem_ea::flagop(b, 0x1, 0),
            Insn::Stc => sem_ea::flagop(b, 0x1, 1),
            Insn::Cld => sem_ea::flagop(b, 0x400, 0),
            Insn::Std => sem_ea::flagop(b, 0x400, 1),
            Insn::Cli => sem_ea::flagop(b, 0x200, 0),
            Insn::Sti => sem_ea::flagop(b, 0x200, 1),
            Insn::BswapRv => sem_ea::bswap(b, w, decode::op_reg(d)),
            Insn::NopEv => sem_ea::nop(b),
            Insn::Endbr => sem_ea::nop(b),
            Insn::Ud2 => {
                if mode == 16 {
                    sem_ea::int_real(b, eip, 0, 6, sa, sseg)
                } else {
                    sem_ea::trap(b, eip, 0x06)
                }
            }
            Insn::Int3 => {
                if mode == 16 {
                    sem_ea::int_real(b, eip, u32::from(d.len), 3, sa, sseg)
                } else {
                    sem_ea::int_n(b, eip, 3)
                }
            }
            Insn::IntIb => {
                if mode == 16 {
                    sem_ea::int_real(b, eip, u32::from(d.len), d.imm as u8, sa, sseg)
                } else {
                    sem_ea::int_n(b, eip, d.imm as u8)
                }
            }
            Insn::InAlIb => {
                let port = b.konst::<W64>(d.imm);
                sem_ea::io_in(b, 8, port, d)
            }
            Insn::InEvIb => {
                let port = b.konst::<W64>(d.imm);
                sem_ea::io_in(b, w, port, d)
            }
            Insn::OutIbAl => {
                let port = b.konst::<W64>(d.imm);
                sem_ea::io_out(b, 8, port, d)
            }
            Insn::OutIbEv => {
                let port = b.konst::<W64>(d.imm);
                sem_ea::io_out(b, w, port, d)
            }
            Insn::InAlDx => {
                let port = dx_port(b);
                sem_ea::io_in(b, 8, port, d)
            }
            Insn::InEvDx => {
                let port = dx_port(b);
                sem_ea::io_in(b, w, port, d)
            }
            Insn::OutDxAl => {
                let port = dx_port(b);
                sem_ea::io_out(b, 8, port, d)
            }
            Insn::OutDxEv => {
                let port = dx_port(b);
                sem_ea::io_out(b, w, port, d)
            }
            Insn::Syscall | Insn::SyscallAmd => sem::syscall(b, eip),
            Insn::Pause | Insn::PtwriteRv | Insn::UwrmsrRvEv => sem_ea::nop(b),
            Insn::RdpidRv => sem_ea::rdpid(b, w, &ea, d),
            Insn::UrdmsrRvEv => sem_ea::urdmsr(b, &ea),
            Insn::Rdpmc => sem_ea::rdpmc(b),
            // 特権キャッシュ制御はユーザーモードでは #GP。実モードは
            // CPL0 相当なので、キャッシュを持たない近似で no-op。
            Insn::Invd | Insn::Wbinvd | Insn::Wbnoinvd | Insn::InvlpgMb => {
                if mode == 16 {
                    sem_ea::nop(b)
                } else {
                    sem_ea::protection(b, eip)
                }
            }
            // MSR アクセスもユーザーモードでは #GP。システムモード側は
            // MSR 空間を持たない最小近似（RDMSR=0、WRMSR=no-op）。
            Insn::Rdmsr => {
                if mode == 16 {
                    sem_ea::rdmsr(b)
                } else {
                    sem_ea::protection(b, eip)
                }
            }
            Insn::Wrmsr => {
                if mode == 16 {
                    sem_ea::wrmsr(b)
                } else {
                    sem_ea::protection(b, eip)
                }
            }
            // SYSRET は CPL0 専用。実モードではエンコード自体が無効。
            Insn::Sysret | Insn::SysretAmd => {
                if mode == 16 {
                    sem_ea::int_real(b, eip, 0, 6, sa, sseg)
                } else {
                    sem_ea::protection(b, eip)
                }
            }
            // SMX/VMX/SMM の実行環境はモデル化しない。CR4.SMXE=0、
            // VMX 非動作・SMM 外なので、これらは #UD となる。実モードでは
            // 例外を IVT[6] へ配送し、ユーザーモードでは GAP-0026 の
            // 未配送境界に従って Undefined を返す。
            Insn::Getsec | Insn::Rsm | Insn::VmreadEvGv | Insn::VmwriteGvEv => {
                if mode == 16 {
                    sem_ea::int_real(b, eip, 0, 6, sa, sseg)
                } else {
                    sem_ea::undefined(b, eip)
                }
            }
            Insn::Int1 => {
                if mode == 16 {
                    sem_ea::int_real(b, eip, u32::from(d.len), 1, sa, sseg)
                } else {
                    sem_ea::int_n(b, eip, 1)
                }
            }
            Insn::Ud0GvEv | Insn::Udb => {
                if mode == 16 {
                    sem_ea::int_real(b, eip, 0, 6, sa, sseg)
                } else {
                    sem_ea::trap(b, eip, 0x06)
                }
            }
            Insn::Cpuid => sem::cpuid(b),
            Insn::ImulGvEv => sem_ea::imul2(b, w, reg, &ea, d),
            Insn::ImulGvEvIz => sem_ea::imul3(b, w, reg, &ea, d, iz as i64),
            Insn::ImulGvEvIb => sem_ea::imul3(b, w, reg, &ea, d, ib8 as i64),
            Insn::IncRv => sem_ea::incdec(b, true, w, &Rm::Reg(decode::op_reg(d)), d),
            Insn::DecRv => sem_ea::incdec(b, false, w, &Rm::Reg(decode::op_reg(d)), d),
            Insn::Pusha => sem_ea::pusha(b, w, sa, sseg),
            Insn::Popa => sem_ea::popa(b, w, sa, sseg),
            Insn::CmpxchgEbGb => sem_ea::cmpxchg(b, 8, &ea, d, reg),
            Insn::CmpxchgEvGv => sem_ea::cmpxchg(b, w, &ea, d, reg),
            Insn::XaddEbGb => sem_ea::xadd(b, 8, &ea, d, reg),
            Insn::XaddEvGv => sem_ea::xadd(b, w, &ea, d, reg),
            Insn::BsfGvEv => sem_ea::bsfx(b, w, false, reg, &ea, d),
            Insn::BsrGvEv => sem_ea::bsfx(b, w, true, reg, &ea, d),
            Insn::LzcntGvEv => sem_ea::lzcnt(b, w, reg, &ea, d),
            // ADCX/ADOX の必須接頭辞（66/F3）はオペコード選択子で、
            // オペランド幅を縮めない。幅は REX.W ? 64 : 32 に固定。
            Insn::AdcxGvEv => {
                sem_ea::adcx(b, if d.rex & 8 != 0 { 64 } else { 32 }, false, reg, &ea, d)
            }
            Insn::AdoxGvEv => {
                sem_ea::adcx(b, if d.rex & 8 != 0 { 64 } else { 32 }, true, reg, &ea, d)
            }
            Insn::Ud1 => {
                if mode == 16 {
                    sem_ea::int_real(b, eip, 0, 6, sa, sseg)
                } else {
                    sem_ea::trap(b, eip, 0x06)
                }
            }
            Insn::LoopneJb => sem_ea::loopcc(b, 0, eip, u32::from(d.len), d.rel, d),
            Insn::LoopeJb => sem_ea::loopcc(b, 1, eip, u32::from(d.len), d.rel, d),
            Insn::LoopJb => sem_ea::loopcc(b, 2, eip, u32::from(d.len), d.rel, d),
            Insn::JcxzJb => sem_ea::loopcc(b, 3, eip, u32::from(d.len), d.rel, d),
            Insn::EnterIwIb => sem_ea::enter(b, sw, d.imm, d.imm2, sa, sseg),
            Insn::Xlat => sem_ea::xlat(b, d, seg),
            Insn::Rdtsc => sem_ea::rdtsc(b),
            Insn::PopcntGvEv => sem_ea::popcnt(b, w, reg, d, &ea),
            Insn::Cmpxchg8bMq => {
                // REX.W 形は CMPXCHG16B で `cx16` が要る。デコードは
                // `cx8` で通ったが、ワイド形の機能旗はここで検査する。
                if d.rex & 8 != 0 && feats & polyisa_guest_x86::FEAT_CX16 == 0 {
                    return sem_ea::trap(b, eip, 0x06).map(|_| true);
                }
                sem_ea::cmpxchg_m(b, d.rex & 8 != 0, d, &ea)
            }
            // 0F AE 群。fence/clflush は機能シミュレーション上は無意味論。
            Insn::LdmxcsrMd => sem_ea::ldmxcsr(b, &ea),
            Insn::StmxcsrMd => sem_ea::stmxcsr(b, &ea),
            Insn::Lfence | Insn::Mfence | Insn::ClflushMb | Insn::Sfence => sem_ea::mem_hint(b),
            // SSE3。
            Insn::HaddpsXvWv => sem_ea::phaddsub_f(b, false, 32, d, &ea),
            Insn::HaddpdXvWv => sem_ea::phaddsub_f(b, false, 64, d, &ea),
            Insn::HsubpsXvWv => sem_ea::phaddsub_f(b, true, 32, d, &ea),
            Insn::HsubpdXvWv => sem_ea::phaddsub_f(b, true, 64, d, &ea),
            Insn::AddsubpsXvWv => sem_ea::addsub(b, 32, d, &ea),
            Insn::AddsubpdXvWv => sem_ea::addsub(b, 64, d, &ea),
            Insn::LddquXvMv => sem_ea::mov_x_w(b, d, &ea),
            Insn::Fwait => {
                let has_pending = sem_ea::x87_has_unmasked_pending(b);
                if mode == 16 {
                    b.if_then(has_pending, |b| sem_ea::int_real(b, eip, 0, 16, sa, sseg))
                } else {
                    b.if_then(has_pending, |b| sem_ea::fp_exception(b, eip))
                }
            }
            Insn::InsEbDx => {
                sem_ea::str_op(b, sem_ea::Str::Ins, 8, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::InsEvDx => {
                sem_ea::str_op(b, sem_ea::Str::Ins, w, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::OutsDxEb => {
                sem_ea::str_op(b, sem_ea::Str::Outs, 8, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::OutsDxEv => {
                sem_ea::str_op(b, sem_ea::Str::Outs, w, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::BoundGvMp => sem_ea::bound(b, w, d, &ea, eip, mode, sa, sseg),
            Insn::PopCs => sem_ea::pop_sr(b, 1, sw, sa, sseg),
            Insn::SmswEw => sem_ea::smsw(b, &ea),
            // LMSW/LGDT/LIDT/LLDT/LTR は CPL0 専用。実モードは CPL0 相当
            // だが、32/64 ビットの本経路は Linux ユーザーモードなので #GP
            // に揃える。SGDT/SIDT/SLDT/STR/SMSW は UMIP=0 の非特権命令。
            Insn::LmswEw => {
                if mode == 16 {
                    sem_ea::lmsw(b, &ea, eip)
                } else {
                    sem_ea::protection(b, eip)
                }
            }
            // 0F 00/01 のシステム状態群。ディスクリプタ機構を持たない
            // モデルでは保護系の検査は全て失敗（ZF=0）で近似する。
            Insn::SldtEw => sem_ea::sldt(b, false, &ea, mode, eip, sa, sseg),
            Insn::StrEw => sem_ea::sldt(b, true, &ea, mode, eip, sa, sseg),
            Insn::LldtEw => {
                if mode == 16 {
                    sem_ea::lldt(b, false, &ea, mode, eip, sa, sseg)
                } else {
                    sem_ea::protection(b, eip)
                }
            }
            Insn::LtrEw => {
                if mode == 16 {
                    sem_ea::lldt(b, true, &ea, mode, eip, sa, sseg)
                } else {
                    sem_ea::protection(b, eip)
                }
            }
            Insn::VerrEw | Insn::VerwEw => sem_ea::verrw(b, mode, eip, sa, sseg),
            Insn::LarGvEw | Insn::LslGvEw => sem_ea::lar_lsl(b, mode, eip, sa, sseg),
            Insn::SgdtMs => sem_ea::sgdt(b, &ea, mode),
            Insn::SidtMs => sem_ea::sidt(b, &ea, mode),
            Insn::LgdtMs => {
                if mode == 16 {
                    sem_ea::lgdt(b, &ea, mode)
                } else {
                    sem_ea::protection(b, eip)
                }
            }
            Insn::LidtMs => {
                if mode == 16 {
                    sem_ea::lidt(b, &ea, mode)
                } else {
                    sem_ea::protection(b, eip)
                }
            }
            // SERIALIZE は逐次化 no-op。
            Insn::Serialize => sem_ea::nop(b),
            Insn::RdrandRv => sem_ea::rdrand(b, w, &ea, d),
            Insn::RdseedRv => sem_ea::rdrand(b, w, &ea, d),
            Insn::RdfsbaseRv => sem_ea::fsgsbase(b, w, &ea, false, false, d),
            Insn::RdgsbaseRv => sem_ea::fsgsbase(b, w, &ea, true, false, d),
            Insn::WrfsbaseRv => sem_ea::fsgsbase(b, w, &ea, false, true, d),
            Insn::WrgsbaseRv => sem_ea::fsgsbase(b, w, &ea, true, true, d),
            // 影響スタックはモデル化しない: INCSSP/SETSSBSY/CLRSSBSY/
            // RSTORSSP は no-op、RDSSP は 0 固定、WRSS/WRUSS は通常
            // ストア。
            Insn::RdsspdRv => sem_ea::rdssp(b, w, &ea, d),
            Insn::IncsspdRv
            | Insn::Setssbsy
            | Insn::ClrssbsyMq
            | Insn::RstorsspMq
            | Insn::Saveprevssp => sem_ea::nop(b),
            // WRSS/WRUSS のメモリ幅は d/q 固定。WRUSS の必須 66 は
            // オペコード選択子でオペランド幅を縮めないので、osize
            // ではなく rex.W から決める（ADCX/ADOX と同じ）。
            Insn::WrssdMvGv | Insn::WrussdMvGv => sem_ea::mov_e(
                b,
                if d.rex & 8 != 0 { 64 } else { 32 },
                &ea,
                d,
                Src::Reg(reg),
            ),
            // PKU は実状態。EAX=PKRU / PKRU=EAX。
            Insn::Rdpkru => sem_ea::rdpkru(b),
            Insn::Wrpkru => sem_ea::wrpkru(b),
            // XCR0 と保存領域。XGETBV/XSETBV は EDX:EAX 経由。
            Insn::Xgetbv => sem_ea::xgetbv(b),
            Insn::Xsetbv => sem_ea::xsetbv(b, eip),
            Insn::Fxsave => sem_ea::fxsave(b, &ea, mode),
            Insn::Fxrstor => sem_ea::fxrstor(b, &ea, mode),
            Insn::Xsave | Insn::Xsaveopt => sem_ea::xsave(b, &ea, mode),
            Insn::Xrstor => sem_ea::xrstor(b, &ea, mode),
            // TSX。XBEGIN は常にアボートしてフォールバックへ分岐、
            // XTEST はトランザクション外なので ZF=1。XEND/XABORT は
            // トランザクション外では #GP/無効だが近似の no-op。
            Insn::XbeginJz => sem_ea::xbegin(b, eip, jz_len, d.rel),
            Insn::Xtest => sem_ea::xtest(b),
            // UIF=0・ウェイク即時の近似で CF=0。
            Insn::Testui | Insn::UmwaitRv => sem_ea::cf_clear(b),
            // UIRET/CLUI/STUI/SENDUIPI（ユーザー割り込みは配送
            // しない）、UMONITOR/TPAUSE（監視・タイマーなし）、
            // CLWB/CLFLUSHOPT/CLDEMOTE（キャッシュ階層なし）、
            // HRESET（履歴なし）— すべて近似の no-op。
            Insn::Xend
            | Insn::XabortIb
            | Insn::Uiret
            | Insn::Clui
            | Insn::Stui
            | Insn::SenduipiRv
            | Insn::UmonitorRv
            | Insn::TpauseRv
            | Insn::ClwbMb
            | Insn::ClflushoptMb
            | Insn::CldemoteMb
            | Insn::HresetIb => sem_ea::nop(b),
            // MOVDIRI は通常ストアとして近似。
            Insn::MovdiriMvGv => sem_ea::mov_e(b, w, &ea, d, Src::Reg(reg)),
            // MOVDIR64B/ENQCMD/ENQCMDS は reg の指す宛先へ
            // 64 バイトコピーする近似。
            Insn::Movdir64bGvMv | Insn::EnqcmdGvMv | Insn::EnqcmdsGvMv => {
                sem_ea::movdir64b(b, reg, &ea, m64)
            }
            Insn::MovsB => {
                sem_ea::str_op(b, sem_ea::Str::Movs, 8, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::MovsV => {
                sem_ea::str_op(b, sem_ea::Str::Movs, w, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::StosB => {
                sem_ea::str_op(b, sem_ea::Str::Stos, 8, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::StosV => {
                sem_ea::str_op(b, sem_ea::Str::Stos, w, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::LodsB => {
                sem_ea::str_op(b, sem_ea::Str::Lods, 8, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::LodsV => {
                sem_ea::str_op(b, sem_ea::Str::Lods, w, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::ScasB => {
                sem_ea::str_op(b, sem_ea::Str::Scas, 8, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::ScasV => {
                sem_ea::str_op(b, sem_ea::Str::Scas, w, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::CmpsB => {
                sem_ea::str_op(b, sem_ea::Str::Cmps, 8, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::CmpsV => {
                sem_ea::str_op(b, sem_ea::Str::Cmps, w, d, eip, seg, seg_ss, es, mode == 16)
            }
            Insn::MovAlOb => sem_ea::mov_moffs_ld(b, 8, d.imm, seg, seg_ss, d, mode == 16),
            Insn::MovEaxOv => sem_ea::mov_moffs_ld(b, w, d.imm, seg, seg_ss, d, mode == 16),
            Insn::MovObAl => sem_ea::mov_moffs_st(b, 8, d.imm, seg, seg_ss, d, mode == 16),
            Insn::MovOvEax => sem_ea::mov_moffs_st(b, w, d.imm, seg, seg_ss, d, mode == 16),
            Insn::BtEvGv => {
                let n = gr_sext64(b, reg, w);
                sem_ea::bt_op(b, 0, w, &ea, d, n, false)
            }
            Insn::BtEvIb => {
                let n = b.konst::<W64>(ib8 as i8 as i64 as u64);
                sem_ea::bt_op(b, 0, w, &ea, d, n, true)
            }
            Insn::BtsEvGv => {
                let n = gr_sext64(b, reg, w);
                sem_ea::bt_op(b, 1, w, &ea, d, n, false)
            }
            Insn::BtsEvIb => {
                let n = b.konst::<W64>(ib8 as i8 as i64 as u64);
                sem_ea::bt_op(b, 1, w, &ea, d, n, true)
            }
            Insn::BtrEvGv => {
                let n = gr_sext64(b, reg, w);
                sem_ea::bt_op(b, 2, w, &ea, d, n, false)
            }
            Insn::BtrEvIb => {
                let n = b.konst::<W64>(ib8 as i8 as i64 as u64);
                sem_ea::bt_op(b, 2, w, &ea, d, n, true)
            }
            Insn::BtcEvGv => {
                let n = gr_sext64(b, reg, w);
                sem_ea::bt_op(b, 3, w, &ea, d, n, false)
            }
            Insn::BtcEvIb => {
                let n = b.konst::<W64>(ib8 as i8 as i64 as u64);
                sem_ea::bt_op(b, 3, w, &ea, d, n, true)
            }
            Insn::ShldEvGvIb => sem_ea::shxd(b, true, w, &ea, d, reg, ShiftCnt::Imm(d.imm as u32)),
            Insn::ShldEvGvCl => sem_ea::shxd(b, true, w, &ea, d, reg, ShiftCnt::Cl),
            Insn::ShrdEvGvIb => sem_ea::shxd(b, false, w, &ea, d, reg, ShiftCnt::Imm(d.imm as u32)),
            Insn::ShrdEvGvCl => sem_ea::shxd(b, false, w, &ea, d, reg, ShiftCnt::Cl),
            // ===== セグメント・特権 =====
            // セレクタ 6/7 は #UD。未対応として旧経路（＝Unimplemented）へ落ちる。
            Insn::MovEwSr => {
                // 8086/80186 には ES/CS/SS/DS しかなく、reg の上位ビットは
                // 無視される。80286 以降は /6,/7 が #UD、/4,/5 が FS/GS。
                let mut s = (d.modrm >> 3) & 7;
                if mode == 16 && feats & polyisa_guest_x86::FEAT_I286 == 0 {
                    s &= 3;
                }
                if s > 5 {
                    return Ok(false);
                }
                // 80386 の o32 形で r32 宛てのときはセレクタをゼロ拡張して
                // 32 ビット書き込む（メモリ形は word のまま。SST 80386 実測）。
                if w == 32
                    && let polyisa_guest_x86::decode::Rm::Reg(g) = &ea
                {
                    let v: B::V<W16> = b.get(polyisa_guest_x86::sem::sreg_ref(s));
                    let v32 = b.zext::<W16, W32>(v);
                    b.set(g.state(), v32);
                    return Ok(true);
                }
                sem_ea::mov_sr_st(b, s, &ea)
            }
            Insn::MovSrEw => {
                let mut s = (d.modrm >> 3) & 7;
                if mode == 16 && feats & polyisa_guest_x86::FEAT_I286 == 0 {
                    s &= 3;
                }
                if s > 5 {
                    return Ok(false);
                }
                sem_ea::mov_sr_ld(b, s, &ea)
            }
            Insn::PushEs => sem_ea::push_sr(b, 0, sw, sa, sseg),
            Insn::PushCs => sem_ea::push_sr(b, 1, sw, sa, sseg),
            Insn::PushSs => sem_ea::push_sr(b, 2, sw, sa, sseg),
            Insn::PushDs => sem_ea::push_sr(b, 3, sw, sa, sseg),
            Insn::PushFs => sem_ea::push_sr(b, 4, sw, sa, sseg),
            Insn::PushGs => sem_ea::push_sr(b, 5, sw, sa, sseg),
            Insn::PopEs => sem_ea::pop_sr(b, 0, sw, sa, sseg),
            Insn::PopSs => sem_ea::pop_sr(b, 2, sw, sa, sseg),
            Insn::PopDs => sem_ea::pop_sr(b, 3, sw, sa, sseg),
            Insn::PopFs => sem_ea::pop_sr(b, 4, sw, sa, sseg),
            Insn::PopGs => sem_ea::pop_sr(b, 5, sw, sa, sseg),
            Insn::ArplEwGw => sem_ea::arpl(b, d, &ea, eip, mode, sa, sseg),
            Insn::Sysenter => sem_ea::sysenter(b, eip),
            Insn::Sysexit => sem_ea::sysexit(b, if d.rex & 8 != 0 { 64 } else { 32 }),
            // HLT は CPL0 専用だが旧経路と同じく nop として扱う。
            Insn::Hlt => Ok(()),
            // CLTS は CR0.TS を下ろすが、CR0 をモデル化していないので nop。
            Insn::Clts => Ok(()),
            Insn::AaddMvGv => sem_ea::rao_op(b, 0, w, d, &ea),
            Insn::AandMvGv => sem_ea::rao_op(b, 1, w, d, &ea),
            Insn::AorMvGv => sem_ea::rao_op(b, 2, w, d, &ea),
            Insn::AxorMvGv => sem_ea::rao_op(b, 3, w, d, &ea),
            Insn::CmpoxaddEvGv => sem_ea::cmpccxadd(b, 0, vw, d, &ea),
            Insn::CmpnoxaddEvGv => sem_ea::cmpccxadd(b, 1, vw, d, &ea),
            Insn::CmpbxaddEvGv => sem_ea::cmpccxadd(b, 2, vw, d, &ea),
            Insn::CmpnbxaddEvGv => sem_ea::cmpccxadd(b, 3, vw, d, &ea),
            Insn::CmpzxaddEvGv => sem_ea::cmpccxadd(b, 4, vw, d, &ea),
            Insn::CmpnzxaddEvGv => sem_ea::cmpccxadd(b, 5, vw, d, &ea),
            Insn::CmpbexaddEvGv => sem_ea::cmpccxadd(b, 6, vw, d, &ea),
            Insn::CmpnbexaddEvGv => sem_ea::cmpccxadd(b, 7, vw, d, &ea),
            Insn::CmpsxaddEvGv => sem_ea::cmpccxadd(b, 8, vw, d, &ea),
            Insn::CmpnsxaddEvGv => sem_ea::cmpccxadd(b, 9, vw, d, &ea),
            Insn::CmppxaddEvGv => sem_ea::cmpccxadd(b, 10, vw, d, &ea),
            Insn::CmpnpxaddEvGv => sem_ea::cmpccxadd(b, 11, vw, d, &ea),
            Insn::CmplxaddEvGv => sem_ea::cmpccxadd(b, 12, vw, d, &ea),
            Insn::CmpnlxaddEvGv => sem_ea::cmpccxadd(b, 13, vw, d, &ea),
            Insn::CmplexaddEvGv => sem_ea::cmpccxadd(b, 14, vw, d, &ea),
            Insn::CmpnlexaddEvGv => sem_ea::cmpccxadd(b, 15, vw, d, &ea),
            Insn::MulEb => sem_ea::mulx(b, 8, d, &ea, false),
            Insn::MulEv => sem_ea::mulx(b, w, d, &ea, false),
            Insn::ImulEb => sem_ea::mulx(b, 8, d, &ea, true),
            Insn::ImulEv => sem_ea::mulx(b, w, d, &ea, true),
            Insn::DivEb => sem_ea::divx(b, 8, d, &ea, eip, u32::from(d.len), sa, sseg, mode, false),
            Insn::DivEv => sem_ea::divx(b, w, d, &ea, eip, u32::from(d.len), sa, sseg, mode, false),
            Insn::IdivEb => sem_ea::divx(b, 8, d, &ea, eip, u32::from(d.len), sa, sseg, mode, true),
            Insn::IdivEv => sem_ea::divx(b, w, d, &ea, eip, u32::from(d.len), sa, sseg, mode, true),
            _ => {
                if let Some(done) = dispatch_map_simd(b, d, &ea, reg, w, vw, seg, m64)? {
                    break 'arm Ok(done);
                }
                if let Some(done) = dispatch_map_x87(b, d, &ea, mode)? {
                    break 'arm Ok(done);
                }
                return Ok(false);
            }
        };
        r.map(|()| true)
    };
    if matches!(r, Ok(true)) && npx {
        // 80287 転送プロトコル: ポート F8 へ命令語 [opcode, modrm]、
        // FC へ [IP, CS, EAオフセット, オペランドのセグメント]（記憶形）
        // または FC へ [IP, CS]（mod=11 の st(i) 形）。
        let f8 = b.konst::<W64>(0xF8);
        let fc = b.konst::<W64>(0xFC);
        let iw = b.konst::<W16>(u16::from(d.opcode) | (u16::from(d.modrm) << 8));
        let ipw = b.konst::<W16>(eip as u16);
        let csw = b.get(sem::sreg_ref(1));
        let sgw = b.konst::<W16>((seg >> 4) as u16);
        b.port_out::<W16>(f8, iw)?;
        b.port_out::<W16>(fc, ipw)?;
        b.port_out::<W16>(fc, csw)?;
        if let Rm::Mem { a, .. } = &ea {
            let sb = b.konst::<W64>(seg);
            let off = b.sub::<W64>(*a, sb);
            let eaw = b.trunc::<W64, W16>(off);
            b.port_out::<W16>(fc, eaw)?;
            b.port_out::<W16>(fc, sgw)?;
        }
    }
    r
}
