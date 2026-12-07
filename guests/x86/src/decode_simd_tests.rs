// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 の機能ゲート、VEX・EVEX・3DNow!・SSE4a デコードの単体テストである。

use super::*;

#[test]
fn feature_gated_decode() {
    // 既定の decode/decode_model は DEFAULT_FEATS（先頭モデル x86_64）
    // を使うので CPUID は解読できる。
    assert_eq!(decode(0xFA2, 16), Some(Insn::EnCpuid));
    assert_eq!(decode(0xF05, 16), Some(Insn::EnSyscall));
    // 列挙デコーダ：機能が無ければ解読しない（legacy 経路のゲート）。
    assert_eq!(decode_model_ex(0xFA2, 16, true, 0), None);
    assert_eq!(
        decode_model_ex(0xFA2, 16, true, FEAT_CPUID),
        Some(Insn::EnCpuid)
    );
    assert_eq!(decode_model_ex(0xF05, 16, true, 0), None);
    assert_eq!(
        decode_model_ex(0xF05, 16, true, FEAT_SYSCALL),
        Some(Insn::EnSyscall)
    );
    // CMOV は P6 以降。列挙デコーダでもゲートする。
    assert_eq!(decode_model_ex(0xF44C0, 24, true, 0), None);
    assert_eq!(
        decode_model_ex(0xF44C0, 24, true, FEAT_CMOV),
        Some(Insn::Cmove)
    );
    // マップデコーダ（map 経路）でも同じ機能でゲートする。
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    assert!(decode_map(&[0x0F, 0xA2], modes, 0).is_none());
    assert_eq!(
        decode_map(&[0x0F, 0xA2], modes, FEAT_CPUID).map(|d| d.insn),
        Some(Insn::Cpuid)
    );
    assert!(decode_map(&[0x0F, 0x05], modes, 0).is_none());
    // MOVUPS xmm,xmm（0F 10 /r mod=11）は SSE が無いと解読しない。
    assert!(decode_map(&[0x0F, 0x10, 0xC0], modes, 0).is_none());
    assert!(decode_map(&[0x0F, 0x10, 0xC0], modes, FEAT_SSE).is_some());
    // XSAVEC は xsavec でゲートする（0F C7 /4、メモリ形）。
    assert!(decode_map(&[0x0F, 0xC7, 0x23], modes, FEAT_XSAVE).is_none());
    assert_eq!(
        decode_map(&[0x0F, 0xC7, 0x23], modes, FEAT_XSAVE | FEAT_XSAVEC).map(|d| d.insn),
        Some(Insn::XsavecMem)
    );
    // EMMS は MMX でゲートする。
    assert!(decode_map(&[0x0F, 0x77], modes, 0).is_none());
    assert!(decode_map(&[0x0F, 0x77], modes, FEAT_MMX).is_some());
}

#[test]
fn vex_decode() {
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    let avx = FEAT_AVX | FEAT_SSE | FEAT_SSE2;
    // C5 F8 77 = VZEROUPPER（VEX.128.0F 77、vvvv フィールド=1111b）。
    let d = decode_map(&[0xC5, 0xF8, 0x77], modes, avx).unwrap();
    assert_eq!(d.insn, Insn::Vzeroupper);
    assert_eq!(d.len, 3);
    assert!(d.vex);
    // C5 FC 77 = VZEROALL（VEX.256.0F 77、L=1）。
    let d = decode_map(&[0xC5, 0xFC, 0x77], modes, avx).unwrap();
    assert_eq!(d.insn, Insn::Vzeroall);
    assert!(d.vex && d.vex_l);
    // VADDPS xmm0, xmm1, xmm2: C5 F0 58 C2（フィールド ~vvvv=1110
    // → src1=xmm1、pp=00=NP）。
    let d = decode_map(&[0xC5, 0xF0, 0x58, 0xC2], modes, avx).unwrap();
    assert_eq!(d.insn, Insn::VaddpsXvHvWv);
    assert_eq!(d.vex_v, 1);
    assert!(!d.vex_l);
    // VADDPS ymm0, ymm1, ymm2: C5 F4 58 C2（L=1）。
    let d = decode_map(&[0xC5, 0xF4, 0x58, 0xC2], modes, avx).unwrap();
    assert_eq!(d.insn, Insn::VaddpsXvHvWv);
    assert!(d.vex_l);
    // VMOVSS xmm0, xmm1, xmm2: C5 F2 10 C2（pp=10=F3、L0）。
    let d = decode_map(&[0xC5, 0xF2, 0x10, 0xC2], modes, avx).unwrap();
    assert_eq!(d.insn, Insn::VmovssXvHvWv);
    // VMOVUPS は vvvv フィールド=1111b が必須: C5 F8 10 C0。
    assert_eq!(
        decode_map(&[0xC5, 0xF8, 0x10, 0xC0], modes, avx).map(|d| d.insn),
        Some(Insn::VmovupsXvWv)
    );
    // NP 0x10 でフィールド 1110（src1=xmm1）は解読しない。
    assert!(decode_map(&[0xC5, 0xF4, 0x10, 0xC0], modes, avx).is_none());
    // AVX 無しのモデルでは VEX 経路は解読しない。
    assert!(decode_map(&[0xC5, 0xF8, 0x77], modes, FEAT_SSE | FEAT_SSE2).is_none());
    // 32 ビットモードでは mod!=11 なら LES/LDS として解読する。
    let m32 = (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A32 << MODE_ADR_SHIFT);
    let d = decode_map(&[0xC5, 0x00, 0x11, 0x22], m32, avx);
    assert!(d.is_some(), "C5 00 は 32 ビットで LDS");
    // 3 バイト VEX（C4）。C4 E1 3C 58 C2 = VADDPS ymm0,ymm8,ymm2
    // （~RXB=111、map=1、W=0、~vvvv=0111→src1=ymm8、L=1）。
    let d = decode_map(&[0xC4, 0xE1, 0x3C, 0x58, 0xC2], modes, avx).unwrap();
    assert_eq!(d.insn, Insn::VaddpsXvHvWv);
    assert_eq!(d.vex_v, 8);
    assert!(d.vex_l);
    // C4 41 7C 10 C0 = VMOVUPS ymm8,ymm8（~RXB=010→R=1・B=1 で
    // 64 ビットモードではレジスタ 8-15 まで届く）。rex に畳まれる。
    let d = decode_map(&[0xC4, 0x41, 0x7C, 0x10, 0xC0], modes, avx).unwrap();
    assert_eq!(d.insn, Insn::VmovupsXvWv);
    assert_eq!(d.rex & 0x7, 0b101);
    // 32 ビットモードでは b2 の上位 2 ビットが 11 でないと VEX では
    // なく LES/LDS（C4 41 … は LES のメモリ形として解読される）。
    let d = decode_map(&[0xC4, 0x41, 0x7C, 0x10, 0xC0], m32, avx).unwrap();
    assert_eq!(d.insn, Insn::LesGvMp);
    // C4 C1 7C 10 C0: ~B=0（B 拡張あり）でも 32 ビットモードでは
    // レジスタ拡張は無視される（rex の RXB は立てない）。
    let d = decode_map(&[0xC4, 0xC1, 0x7C, 0x10, 0xC0], m32, avx).unwrap();
    assert_eq!(d.insn, Insn::VmovupsXvWv);
    assert_eq!(d.rex & 0x7, 0);
    // 64 ビットモードでは B=1 で r/m が拡張される。
    let d = decode_map(&[0xC4, 0xC1, 0x7C, 0x10, 0xC0], modes, avx).unwrap();
    assert_eq!(d.rex & 0x7, 1);
    // 0F 38 マップ（mmmmm=2）でこのオペコードには VEX 項目が
    // ないので拒否。
    assert!(decode_map(&[0xC4, 0xE2, 0x7C, 0x18, 0xC0], modes, avx).is_none());
    // レガシー接頭辞（66/F2/F3/LOCK）+VEX は #UD。
    assert!(decode_map(&[0xF0, 0xC5, 0xF8, 0x77], modes, avx).is_none());
    assert!(decode_map(&[0x66, 0xC5, 0xF8, 0x77], modes, avx).is_none());
    assert!(decode_map(&[0xF2, 0xC5, 0xF8, 0x77], modes, avx).is_none());
    assert!(decode_map(&[0xF3, 0xC5, 0xF8, 0x77], modes, avx).is_none());
    // legacy REX+VEX も #UD。REX と VEX の間に別の legacy
    // prefix が入っても、拡張符号化で REX は使えない。
    assert!(decode_map(&[0x40, 0xC5, 0xF8, 0x77], modes, avx).is_none());
    assert!(decode_map(&[0x48, 0x64, 0xC5, 0xF8, 0x77], modes, avx).is_none());
}

#[test]
fn vex_feat_gates() {
    // B1c のフィーチャーゲート：BMI1/BMI2/FMA/F16C それぞれ
    // 固有のフラグで開き、avx だけでは解読しない。
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    let avx = FEAT_AVX | FEAT_SSE | FEAT_SSE2;
    // ANDN eax,ebx,ecx = C4 E2 60 F2 C1（BMI1）。
    assert!(decode_map(&[0xC4, 0xE2, 0x60, 0xF2, 0xC1], modes, avx).is_none());
    let f = avx | FEAT_BMI1;
    assert!(decode_map(&[0xC4, 0xE2, 0x60, 0xF2, 0xC1], modes, f).is_some());
    // BZHI eax,ebx,ecx = C4 E2 70 F5 C3（BMI2）。
    assert!(decode_map(&[0xC4, 0xE2, 0x70, 0xF5, 0xC3], modes, avx | FEAT_BMI1).is_none());
    let f = avx | FEAT_BMI2;
    assert!(decode_map(&[0xC4, 0xE2, 0x70, 0xF5, 0xC3], modes, f).is_some());
    // VFMADD132PS ymm0,ymm1,ymm2 = C4 E2 75 98 C2（FMA）。
    assert!(decode_map(&[0xC4, 0xE2, 0x75, 0x98, 0xC2], modes, avx).is_none());
    let f = avx | FEAT_FMA;
    assert_eq!(
        decode_map(&[0xC4, 0xE2, 0x75, 0x98, 0xC2], modes, f).map(|d| d.insn),
        Some(Insn::Vfmadd132psXvHvWv)
    );
    // VCVTPH2PS xmm0,xmm1 = C4 E2 79 13 C1（F16C）。
    assert!(decode_map(&[0xC4, 0xE2, 0x79, 0x13, 0xC1], modes, avx).is_none());
    let f = avx | FEAT_F16C;
    assert_eq!(
        decode_map(&[0xC4, 0xE2, 0x79, 0x13, 0xC1], modes, f).map(|d| d.insn),
        Some(Insn::Vcvtph2psXvWv)
    );
    // VCVTPS2PH xmm0,xmm1,0 = C4 E3 79 1D C8 00（F16C）。
    assert!(decode_map(&[0xC4, 0xE3, 0x79, 0x1D, 0xC8, 0x00], modes, avx).is_none());
    assert_eq!(
        decode_map(&[0xC4, 0xE3, 0x79, 0x1D, 0xC8, 0x00], modes, f).map(|d| d.insn),
        Some(Insn::Vcvtps2phWvXvIb)
    );
}

#[test]
fn evex_decode() {
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    let f512 = FEAT_AVX512F;
    let fvl = f512 | FEAT_AVX512VL;
    // 62 F1 7E 48 6F C1 = VMOVDQU32 zmm0,zmm1。
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0x48, 0x6F, 0xC1], modes, f512).unwrap();
    assert_eq!(d.insn, Insn::Vmovdqu32XvWv);
    assert_eq!(d.len, 6);
    assert!(d.evex && !d.vex);
    assert_eq!(d.evex_ll, 2);
    // {k1}{z}: 62 F1 7E C9 6F C1 = VMOVDQU32 zmm0{k1}{z},zmm1。
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0xC9, 0x6F, 0xC1], modes, f512).unwrap();
    assert!(d.evex_z && d.evex_aaa == 1);
    // W=1（VMOVDQU64 の形。同じ項目で vex_w が立つ）。
    let d = decode_map(&[0x62, 0xF1, 0xFE, 0x48, 0x6F, 0xD3], modes, f512).unwrap();
    assert!(d.vex_w);
    // 256 ビット形（L'L=01 + k7）は avx512vl が要る。
    assert!(decode_map(&[0x62, 0xF1, 0x7E, 0x2F, 0x6F, 0x1B], modes, f512).is_none());
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0x2F, 0x6F, 0x1B], modes, fvl).unwrap();
    assert_eq!(d.insn, Insn::Vmovdqu32XvWvVl);
    assert_eq!(d.evex_ll, 1);
    assert_eq!(d.evex_aaa, 7);
    // L'L=11 は予約（どの許容集合にも含まれない）。
    assert!(decode_map(&[0x62, 0xF1, 0x7E, 0x68, 0x6F, 0xC1], modes, fvl).is_none());
    // 予約ビット: P0.3=1、P1.2=0、mm=0 は #UD。
    assert!(decode_map(&[0x62, 0xF9, 0x7E, 0x48, 0x6F, 0xC1], modes, f512).is_none());
    assert!(decode_map(&[0x62, 0xF1, 0x7A, 0x48, 0x6F, 0xC1], modes, f512).is_none());
    assert!(decode_map(&[0x62, 0xF0, 0x7E, 0x48, 0x6F, 0xC1], modes, f512).is_none());
    // legacy REX+EVEX は #UD。REX が即前になく接頭辞列の
    // 先頭側にあっても、EVEX との組合せ自体を拒否する。
    assert!(decode_map(&[0x40, 0x62, 0xF1, 0x7E, 0x48, 0x6F, 0xC1], modes, f512).is_none());
    assert!(
        decode_map(
            &[0x48, 0x64, 0x62, 0xF1, 0x7E, 0x48, 0x6F, 0xC1],
            modes,
            f512
        )
        .is_none()
    );
    // LOCK+EVEX は #UD。
    assert!(decode_map(&[0xF0, 0x62, 0xF1, 0x7E, 0x48, 0x6F, 0xC1], modes, f512).is_none());
    // avx512f 無しでは解読しない。
    assert!(decode_map(&[0x62, 0xF1, 0x7E, 0x48, 0x6F, 0xC1], modes, FEAT_AVX).is_none());
    // zmm16-31: 62 A1 7E 48 6F C1 = VMOVDQU32 zmm16,zmm17
    // （~R'=0 で reg 拡張、~X=0 で r/m 拡張）。
    let d = decode_map(&[0x62, 0xA1, 0x7E, 0x48, 0x6F, 0xC1], modes, f512).unwrap();
    assert_eq!(d.insn, Insn::Vmovdqu32XvWv);
    assert!(d.evex_r2);
    assert_eq!(crate::decode::reg_x5(&d), 16);
    assert_eq!(crate::decode::rm_reg_x5(&d), 17);
    // rv 項目は vvvv が未使用（フィールド全 1、vex_v==0）を
    // 要求する。~vvvv=1101（vex_v!=0）のエンコードは拒否。
    let d = decode_map(&[0x62, 0xA1, 0x5E, 0x48, 0x6F, 0xC1], modes, f512);
    assert!(d.is_none());
    // xmm7{k2}{z} 形（disp8 付きストアの検査込み）。
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0x8A, 0x6F, 0x38], modes, fvl).unwrap();
    assert_eq!((d.evex_ll, d.evex_aaa, d.evex_z), (0, 2, true));
    // P0.mmm は 3 ビット。0b100-0b111 は予約で #UD（& 3 で
    // 切ると 0F/0F38/0F3A に化ける）。
    for p0 in [0xF4u8, 0xF5, 0xF6, 0xF7] {
        assert!(
            decode_map(&[0x62, p0, 0x7E, 0x48, 0x6F, 0xC1], modes, fvl).is_none(),
            "p0={p0:#04x}"
        );
    }
    // レガシー接頭辞（66/F2/F3/LOCK）+EVEX は #UD。
    for p in [0xF2u8, 0x66, 0xF3, 0xF0] {
        let mut b = vec![p, 0x62, 0xF1, 0x7E, 0x48, 0x6F, 0xC1];
        assert!(decode_map(&b, modes, fvl).is_none());
        b[4] = 0x6F;
    }
    // EVEX.b の合法性。VMOVDQU32 は broadcast も {er} も
    // 持たないので、reg/mem どちらの b=1 も #UD。
    assert!(decode_map(&[0x62, 0xF1, 0x7E, 0x58, 0x6F, 0xCA], modes, fvl).is_none());
    assert!(decode_map(&[0x62, 0xF1, 0x7E, 0x58, 0x6F, 0x08], modes, fvl).is_none());
    // VADDPS は broadcast（mem b=1）と {er}（reg b=1、L'L が
    // 丸め指定）を両方受理する。
    let d = decode_map(&[0x62, 0xF1, 0x6C, 0x58, 0x58, 0x08], modes, fvl).unwrap();
    assert_eq!(d.insn, Insn::VaddpsXvHvWv);
    assert!(d.evex_b);
    let d = decode_map(&[0x62, 0xF1, 0x6C, 0x38, 0x58, 0xCB], modes, fvl).unwrap();
    assert_eq!(d.insn, Insn::VaddpsXvHvWv);
    assert!(d.evex_b && d.evex_ll == 1);
    // VPADDD は整数演算なので {er} は無い。reg 形の b=1 は
    // #UD だが mem 形の b=1（m32bcst）は受理される。
    assert!(decode_map(&[0x62, 0xF1, 0x45, 0x58, 0xFE, 0xC8], modes, fvl).is_none());
    let d = decode_map(&[0x62, 0xF1, 0x45, 0x58, 0xFE, 0x48, 0x12], modes, fvl).unwrap();
    assert_eq!(d.insn, Insn::VpadddXvHvWv);
    // wsel: EVEX.66.0F FE の W=1 は VPADDD ではなく VPADDQ
    // の位置（D4）。W=1 で 0xFE は #UD。VADDPS は W=0、
    // VADDPD は W=1 だけを受理する。
    assert!(decode_map(&[0x62, 0xF1, 0xC5, 0x48, 0xFE, 0xC8], modes, fvl).is_none());
    let d = decode_map(&[0x62, 0xF1, 0xC5, 0x48, 0xD4, 0xC8], modes, fvl).unwrap();
    assert_eq!(d.insn, Insn::VpaddqXvHvWv);
    assert!(decode_map(&[0x62, 0xF1, 0xEC, 0x48, 0x58, 0xCB], modes, fvl).is_none());
    assert!(decode_map(&[0x62, 0xF1, 0x6D, 0x48, 0x58, 0xCB], modes, fvl).is_none());
    // VMINPS/PD の zmm 形は {sae} を受理する。{sae} のレジスタ形は
    // ベクトル長 512 固定で、L'L には 00 が入る。
    let d = decode_map(&[0x62, 0xF1, 0x74, 0x18, 0x5D, 0xC2], modes, f512).unwrap();
    assert_eq!(d.insn, Insn::VminpsXvHvWv);
    assert!(d.evex_b && d.evex_ll == 0);
    // AVX10.2 の enhanced scalar compare。{sae} は reg 形で
    // 受理する。これらは LLIG で L'L を無視する。opmask を
    // 持たないので aaa!=0 は拒否し、disp8 は SS の 4 倍率。
    let favx10 = FEAT_AVX10_2 | FEAT_AVX512F;
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0x08, 0x2F, 0xC1], modes, favx10).unwrap();
    assert_eq!(d.insn, Insn::VcomxssXvWv);
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0x18, 0x2F, 0xC1], modes, favx10).unwrap();
    assert_eq!(d.insn, Insn::VcomxssXvWv);
    assert!(d.evex_b && d.evex_ll == 0);
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0x38, 0x2F, 0xC1], modes, favx10).unwrap();
    assert_eq!(d.insn, Insn::VcomxssXvWv);
    assert_eq!(d.evex_ll, 1);
    assert!(decode_map(&[0x62, 0xF1, 0x7E, 0x09, 0x2F, 0xC1], modes, favx10).is_none());
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0x08, 0x2F, 0x40, 0x01], modes, favx10).unwrap();
    assert_eq!(d.disp, 4);
    // 埋め込み broadcast は AVX512VL の xmm/ymm 形でもアーキテクチャ仕様上
    // 有効。b=1 のメモリ形で L'L!=2 は #UD ではなく、このバイト列は
    // xmm 幅の vaddps broadcast として avx512vl があればデコードできる
    // （旧テストの期待は誤りだった）。
    let d = decode_map(&[0x62, 0xF1, 0x6C, 0x18, 0x58, 0x48, 0x11], modes, fvl).unwrap();
    assert_eq!(d.insn, Insn::VaddpsXvHvWv);
    assert!(d.evex_b && d.evex_ll == 0);
    // broadcast の disp8 倍率は要素幅（4）。disp8=0x11 -> 0x44。
    assert_eq!(d.disp, 0x44);
    // full-mem タプルの disp8 はベクタ幅スケール（62d7e684 の根本原因修正：
    // 要素幅を掛けると圧縮変位が誤ってスケールされる）。同じオフセット 0x40 が
    // 幅ごとに異なる disp8 に圧縮される（zmm: 1×64、ymm: 2×32、xmm: 4×16）。
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0x48, 0x6F, 0x40, 0x01], modes, f512).unwrap();
    assert_eq!(d.disp, 0x40, "zmm full-mem: disp8=1 x 64");
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0x28, 0x6F, 0x48, 0x02], modes, fvl).unwrap();
    assert_eq!(d.disp, 0x40, "ymm full-mem: disp8=2 x 32");
    let d = decode_map(&[0x62, 0xF1, 0x7E, 0x08, 0x6F, 0x50, 0x04], modes, fvl).unwrap();
    assert_eq!(d.disp, 0x40, "xmm full-mem: disp8=4 x 16");
    // ktestw（0F.99）はデコード失敗の修正対象だった（62d7e684）。
    // glibc/Rust core の EVEX 文字列ルーチンが使用するためデコードできること。
    // ktest は VEX 接頭辞の命令なので AVX 機能フラグが必要。
    let avx = FEAT_AVX | FEAT_SSE | FEAT_SSE2;
    assert!(decode_map(&[0xC5, 0xF8, 0x99, 0xD1], modes, f512 | avx).is_some());
    // B2b の FVM 群。論理演算は 0F マップ（VPANDD）、
    // min/max/mul/abs は 0F38 に分かれる。
    let d = decode_map(&[0x62, 0xD1, 0x45, 0x48, 0xDB, 0xC8], modes, f512).unwrap();
    assert_eq!(d.insn, Insn::VpanddXvHvWv);
    let d = decode_map(&[0x62, 0xD2, 0x45, 0x48, 0x39, 0xC8], modes, f512).unwrap();
    assert_eq!(d.insn, Insn::VpminsdXvHvWv);
    let d = decode_map(&[0x62, 0xD2, 0xB5, 0x48, 0x39, 0xCA], modes, f512).unwrap();
    assert_eq!(d.insn, Insn::VpminsqXvHvWv);
    let d = decode_map(&[0x62, 0xD2, 0xB5, 0x48, 0x3F, 0xCA], modes, f512).unwrap();
    assert_eq!(d.insn, Insn::VpmaxuqXvHvWv);
    // VSQRTPD は単項（vvvv=1111b 必須）。~vvvv=1101
    // （vex_v!=0）の形は #UD。
    let d = decode_map(&[0x62, 0xF1, 0xFD, 0x48, 0x51, 0xCE], modes, f512).unwrap();
    assert_eq!(d.insn, Insn::VsqrtpdXvWv);
    assert!(decode_map(&[0x62, 0xF1, 0xDD, 0x48, 0x51, 0xCE], modes, f512).is_none());
    // VPMULLQ は avx512dq ゲート。VPABSQ は avx512f で
    // 足りる（DQ ではない）。
    assert!(decode_map(&[0x62, 0xD2, 0xB5, 0x48, 0x40, 0xCA], modes, fvl).is_none());
    let d = decode_map(
        &[0x62, 0xD2, 0xB5, 0x48, 0x40, 0xCA],
        modes,
        f512 | FEAT_AVX512DQ,
    )
    .unwrap();
    assert_eq!(d.insn, Insn::VpmullqXvHvWv);
    let d = decode_map(&[0x62, 0xD2, 0xFD, 0x48, 0x1F, 0xCC], modes, f512).unwrap();
    assert_eq!(d.insn, Insn::VpabsqXvWv);
    // VPABSD も単項（vvvv=1111b 必須）。~vvvv=1101 は #UD。
    assert!(decode_map(&[0x62, 0xD2, 0x5D, 0x48, 0x1E, 0xCB], modes, f512).is_none());
    // EVEX.z=1 は aaa!=0（マスク付き）でのみ有効。
    // z=1 + aaa=0 は予約で #UD。
    assert!(decode_map(&[0x62, 0xF1, 0x7E, 0xC8, 0x6F, 0xC1], modes, f512).is_none());
}

#[test]
fn dnow_decode() {
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    // 0F 0F /r imm8。選択バイトは ModRM（と SIB・変位）の後ろ。
    // 0F 0F C1 9E = PFADD mm0,mm1。
    let d = decode_map(&[0x0F, 0x0F, 0xC1, 0x9E], modes, FEAT_DNOW).unwrap();
    assert_eq!(d.insn, Insn::PfaddPqQq);
    assert_eq!(d.len, 4);
    assert_eq!(d.modrm, 0xC1);
    // 0F 0F 05 <disp32> 9E = PFADD mm0,[disp32]（mod=00,r/m=101）。
    // 変位は選択バイトより前に来る。
    let d = decode_map(
        &[0x0F, 0x0F, 0x05, 0x78, 0x56, 0x34, 0x12, 0x9E],
        modes,
        FEAT_DNOW,
    )
    .unwrap();
    assert_eq!(d.insn, Insn::PfaddPqQq);
    assert_eq!(d.len, 8);
    assert_eq!(d.disp, 0x1234_5678);
    // 0F 0F 40 20 9E = PFADD mm0,[rax+0x20]（mod=01、disp8 が選択
    // バイトの前）。
    let d = decode_map(&[0x0F, 0x0F, 0x40, 0x20, 0x9E], modes, FEAT_DNOW).unwrap();
    assert_eq!(d.insn, Insn::PfaddPqQq);
    assert_eq!(d.len, 5);
    assert_eq!(d.disp, 0x20);
    // SIB 形: 0F 0F 04 24 BB = PSWAPD mm0,[rsp]（dnowext）。
    let d = decode_map(&[0x0F, 0x0F, 0x04, 0x24, 0xBB], modes, FEAT_DNOWEXT).unwrap();
    assert_eq!(d.insn, Insn::PswapdPqQq);
    assert_eq!(d.len, 5);
    // 全選択バイトが一意の命令に対応する。
    for (op, want) in [
        (0x0Cu8, Insn::Pi2fwPqQq),
        (0x0D, Insn::Pi2fdPqQq),
        (0x1C, Insn::Pf2iwPqQq),
        (0x1D, Insn::Pf2idPqQq),
        (0x8A, Insn::PfnaccPqQq),
        (0x8E, Insn::PfpnaccPqQq),
        (0x90, Insn::PfcmpgePqQq),
        (0x94, Insn::PfminPqQq),
        (0x96, Insn::PfrcpPqQq),
        (0x97, Insn::PfrsqrtPqQq),
        (0x9A, Insn::PfsubPqQq),
        (0x9E, Insn::PfaddPqQq),
        (0xA0, Insn::PfcmpgtPqQq),
        (0xA4, Insn::PfmaxPqQq),
        (0xA6, Insn::Pfrcpit1PqQq),
        (0xA7, Insn::Pfrsqit1PqQq),
        (0xAA, Insn::PfsubrPqQq),
        (0xAE, Insn::PfaccPqQq),
        (0xB0, Insn::PfcmpeqPqQq),
        (0xB4, Insn::PfmulPqQq),
        (0xB6, Insn::Pfrcpit2PqQq),
        (0xB7, Insn::PmulhrwPqQq),
        (0xBB, Insn::PswapdPqQq),
        (0xBF, Insn::PavgusbPqQq),
    ] {
        let d = decode_map(&[0x0F, 0x0F, 0xC8, op], modes, FEAT_DNOW | FEAT_DNOWEXT);
        assert_eq!(d.map(|d| d.insn), Some(want), "op={op:#04x}");
    }
    // ゲート: 基本 3DNow! は dnow、拡張（PF2IW/PFNACC/PFPNACC/
    // PI2FW/PSWAPD）は dnowext が要る。
    assert!(decode_map(&[0x0F, 0x0F, 0xC8, 0x9E], modes, FEAT_MMX).is_none());
    for op in [0x0Cu8, 0x1C, 0x8A, 0x8E, 0xBB] {
        assert!(
            decode_map(&[0x0F, 0x0F, 0xC8, op], modes, FEAT_DNOW).is_none(),
            "ext op={op:#04x}"
        );
    }
    // 未割り当ての選択バイトは #UD。
    assert!(decode_map(&[0x0F, 0x0F, 0xC8, 0x42], modes, FEAT_DNOW | FEAT_DNOWEXT).is_none());
    // FEMMS（0F 0E）は post-opcode ではなく独立命令。
    let d = decode_map(&[0x0F, 0x0E], modes, FEAT_DNOW).unwrap();
    assert_eq!(d.insn, Insn::Femms);
    assert_eq!(d.len, 2);
    assert!(decode_map(&[0x0F, 0x0E], modes, FEAT_MMX).is_none());
}

#[test]
fn sse4a_decode() {
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    // EXTRQ imm 形（66 0F 78 /0 ib ib）。r/m が宛先、
    // ib は（length, index）の順。
    let d = decode_map(&[0x66, 0x0F, 0x78, 0xC1, 0x20, 0x10], modes, FEAT_SSE4A).unwrap();
    assert_eq!(d.insn, Insn::ExtrqWvIbIb);
    assert_eq!(d.len, 6);
    assert_eq!(d.imm, 0x20);
    assert_eq!(d.imm2, 0x10);
    // /0 以外（reg!=0）は #UD。
    assert!(decode_map(&[0x66, 0x0F, 0x78, 0xC9, 0x20, 0x10], modes, FEAT_SSE4A).is_none());
    // EXTRQ reg 形（66 0F 79 /r）。reg が宛先。
    let d = decode_map(&[0x66, 0x0F, 0x79, 0xCA], modes, FEAT_SSE4A).unwrap();
    assert_eq!(d.insn, Insn::ExtrqXvWv);
    assert_eq!(d.len, 4);
    // メモリ形（mod!=11）は #UD（両形ともレジスタのみ）。
    assert!(decode_map(&[0x66, 0x0F, 0x79, 0x08], modes, FEAT_SSE4A).is_none());
    assert!(decode_map(&[0xF2, 0x0F, 0x79, 0x08], modes, FEAT_SSE4A).is_none());
    // INSERTQ imm 形（F2 0F 78 /r ib ib）。
    let d = decode_map(&[0xF2, 0x0F, 0x78, 0xCA, 0x20, 0x10], modes, FEAT_SSE4A).unwrap();
    assert_eq!(d.insn, Insn::InsertqXvWvIbIb);
    assert_eq!(d.len, 6);
    // INSERTQ reg 形（F2 0F 79 /r）。
    let d = decode_map(&[0xF2, 0x0F, 0x79, 0xCA], modes, FEAT_SSE4A).unwrap();
    assert_eq!(d.insn, Insn::InsertqXvWv);
    // MOVNTSS/MOVNTSD（F3/F2 0F 2B）はメモリ形のみ。
    let d = decode_map(&[0xF3, 0x0F, 0x2B, 0x08], modes, FEAT_SSE4A).unwrap();
    assert_eq!(d.insn, Insn::MovntssMdXv);
    let d = decode_map(&[0xF2, 0x0F, 0x2B, 0x08], modes, FEAT_SSE4A).unwrap();
    assert_eq!(d.insn, Insn::MovntsdMqXv);
    assert!(decode_map(&[0xF3, 0x0F, 0x2B, 0xC8], modes, FEAT_SSE4A).is_none());
    // MONITORX/MWAITX/CLZERO/RDPRU（0F 01 /7 mod=11 副
    // エンコーディング）。各フィーチャーでゲートされる。
    assert_eq!(
        decode_map(&[0x0F, 0x01, 0xFA], modes, FEAT_MWAITX).map(|d| d.insn),
        Some(Insn::Monitorx)
    );
    assert_eq!(
        decode_map(&[0x0F, 0x01, 0xFB], modes, FEAT_MWAITX).map(|d| d.insn),
        Some(Insn::Mwaitx)
    );
    assert_eq!(
        decode_map(&[0x0F, 0x01, 0xFC], modes, FEAT_CLZERO).map(|d| d.insn),
        Some(Insn::Clzero)
    );
    assert_eq!(
        decode_map(&[0x0F, 0x01, 0xFD], modes, FEAT_RDPRU).map(|d| d.insn),
        Some(Insn::Rdpru)
    );
    // ゲート: 各命令は自身のフィーチャービットが要る
    // （mwaitx→monitor の imply 閉包はモデル選択の段階で畳まれる）。
    assert!(decode_map(&[0x0F, 0x01, 0xFA], modes, FEAT_SSE4A).is_none());
    assert!(decode_map(&[0x0F, 0x01, 0xFC], modes, FEAT_MWAITX).is_none());
    assert!(decode_map(&[0x0F, 0x01, 0xFD], modes, FEAT_CLZERO).is_none());
    // 未割り当ての rm（/7 rm=0/1 mod=11）は #UD。
    assert!(
        decode_map(
            &[0x0F, 0x01, 0xF8],
            modes,
            FEAT_MWAITX | FEAT_CLZERO | FEAT_RDPRU
        )
        .is_none()
    );
    // ゲート: sse4a がなければ全形とも #UD。
    for prog in [
        &[0x66, 0x0F, 0x78, 0xC1, 0x20, 0x10][..],
        &[0x66, 0x0F, 0x79, 0xCA][..],
        &[0xF2, 0x0F, 0x78, 0xCA, 0x20, 0x10][..],
        &[0xF2, 0x0F, 0x79, 0xCA][..],
        &[0xF3, 0x0F, 0x2B, 0x08][..],
        &[0xF2, 0x0F, 0x2B, 0x08][..],
    ] {
        assert!(decode_map(prog, modes, FEAT_SSE2).is_none());
    }
}
