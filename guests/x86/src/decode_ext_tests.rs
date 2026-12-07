// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 の XOP・APX・AMX・AVX10 デコードの単体テストである。

use super::*;

#[test]
fn xop_decode() {
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    // VEX.0F3A 形 FMA4（66 0F 3A 69 /r ib）。W=1 で
    // src2=is4・src3=r/m。imm8[7:4]=2 → xmm2。
    let d = decode_map(&[0xC4, 0xE3, 0xF1, 0x69, 0xC3, 0x20], modes, FEAT_FMA4).unwrap();
    assert_eq!(d.insn, Insn::VfmaddpdXvHvWvIv);
    assert_eq!(d.len, 6);
    assert_eq!(d.imm, 0x20);
    assert!(d.vex_w);
    // W=0 の同命令。
    let d = decode_map(&[0xC4, 0xE3, 0x71, 0x69, 0xC3, 0x30], modes, FEAT_FMA4).unwrap();
    assert_eq!(d.insn, Insn::VfmaddpdXvHvWvIv);
    assert!(!d.vex_w);
    // fma4 ゲートなしは #UD（0F 3A 69 は他の命令でもない）。
    assert!(decode_map(&[0xC4, 0xE3, 0xF1, 0x69, 0xC3, 0x20], modes, FEAT_AVX).is_none());
    // FMA4 は VEX C4h ページのみ。XOP.8 の同オペコードは #UD。
    assert!(decode_map(&[0x8F, 0xE8, 0x70, 0x69, 0xC2, 0x30], modes, FEAT_FMA4).is_none());
    // VEX C4 の mmmmm=8/9/10 は予約で #UD（XOP 表に落ちない）。
    for b2 in [0xE8u8, 0xE9, 0xEA] {
        assert!(decode_map(&[0xC4, b2, 0x71, 0x69, 0xC3, 0x20], modes, FEAT_FMA4).is_none());
    }
    // VPCMOV（XOP.8 A2）。
    let d = decode_map(&[0x8F, 0xE8, 0x70, 0xA2, 0xC2, 0x30], modes, FEAT_XOP).unwrap();
    assert_eq!(d.insn, Insn::VpcmovXvHvWvIv);
    // VPCOMB imm 形（XOP.8 CC /r ib）。L=1 は #UD。
    let d = decode_map(&[0x8F, 0xE8, 0x68, 0xCC, 0xCB, 0x02], modes, FEAT_XOP).unwrap();
    assert_eq!(d.insn, Insn::VpcombXvHvWvIb);
    assert_eq!(d.imm, 2);
    assert!(decode_map(&[0x8F, 0xE8, 0x6C, 0xCC, 0xCB, 0x02], modes, FEAT_XOP).is_none());
    // VPCOM は W=1 が予約で #UD。
    assert!(decode_map(&[0x8F, 0xE8, 0xE8, 0xCC, 0xCB, 0x02], modes, FEAT_XOP).is_none());
    // TBM（XOP.9 01 /n と 02 /n）。vvvv が宛先。
    let d = decode_map(&[0x8F, 0xE9, 0x60, 0x01, 0xC9], modes, FEAT_TBM).unwrap();
    assert_eq!(d.insn, Insn::BlcfillByEv);
    assert_eq!(d.vex_v, 3);
    // W=1 は 64 ビットオペランド幅。
    let d = decode_map(&[0x8F, 0xE9, 0xE0, 0x01, 0xC9], modes, FEAT_TBM).unwrap();
    assert_eq!(d.insn, Insn::BlcfillByEv);
    assert!(d.vex_w);
    let d = decode_map(&[0x8F, 0xE9, 0x60, 0x02, 0xF1], modes, FEAT_TBM).unwrap();
    assert_eq!(d.insn, Insn::BlciByEv);
    let d = decode_map(&[0x8F, 0xE9, 0x60, 0x02, 0xC9], modes, FEAT_TBM).unwrap();
    assert_eq!(d.insn, Insn::BlcmskByEv);
    // TBM BEXTR（XOP.A 10 /r id）。imm32。
    let d = decode_map(
        &[0x8F, 0xEA, 0x78, 0x10, 0xD9, 0x44, 0x33, 0x22, 0x11],
        modes,
        FEAT_TBM,
    )
    .unwrap();
    assert_eq!(d.insn, Insn::BextrGvEvId);
    assert_eq!(d.imm, 0x1122_3344);
    // VFRCZ（XOP.9 80-83）。W=1 は予約で #UD。
    let d = decode_map(&[0x8F, 0xE9, 0x78, 0x81, 0xC1], modes, FEAT_XOP).unwrap();
    assert_eq!(d.insn, Insn::VfrczpdXvWv);
    assert!(decode_map(&[0x8F, 0xE9, 0xF8, 0x81, 0xC1], modes, FEAT_XOP).is_none());
    // スカラ形（ss/sd）は L=1 が #UD。
    let d = decode_map(&[0x8F, 0xE9, 0x78, 0x82, 0xC1], modes, FEAT_XOP).unwrap();
    assert_eq!(d.insn, Insn::VfrczssXvWv);
    assert!(decode_map(&[0x8F, 0xE9, 0x7C, 0x82, 0xC1], modes, FEAT_XOP).is_none());
    // パックシフト（XOP.9 90-9B）。W=1 は src/cnt 交換形。
    let d = decode_map(&[0x8F, 0xE9, 0x68, 0x98, 0xC1], modes, FEAT_XOP).unwrap();
    assert_eq!(d.insn, Insn::VpshabXvWvHv);
    assert!(!d.vex_w);
    let d = decode_map(&[0x8F, 0xE9, 0xE8, 0x98, 0xC1], modes, FEAT_XOP).unwrap();
    assert_eq!(d.insn, Insn::VpshabXvWvHv);
    assert!(d.vex_w);
    let d = decode_map(&[0x8F, 0xE9, 0x68, 0x90, 0xC1], modes, FEAT_XOP).unwrap();
    assert_eq!(d.insn, Insn::VprotbXvWvHv);
    // XOP 接頭辞の判別: mmmmm < 8 は POP Ev のレガシー経路。
    // 8F /0 = pop r/m（reg=0 なので XOP ではない）。
    let d = decode_map(&[0x8F, 0x00], modes, FEAT_XOP).unwrap();
    assert_eq!(d.insn, Insn::PopEv);
    // mmmmm が 8/9/10 以外（例: 11）は XOP 文脈の #UD。
    assert!(decode_map(&[0x8F, 0xEB, 0x70, 0x69, 0xC2, 0x30], modes, FEAT_XOP).is_none());
    // XOP 項目の pp!=0 は予約 #UD（vpshab に pp=01）。
    assert!(decode_map(&[0x8F, 0xE9, 0x69, 0x98, 0xC1], modes, FEAT_XOP).is_none());
    // ゲート: xop/tbm/fma4 がないと #UD。
    assert!(decode_map(&[0x8F, 0xE8, 0x70, 0xA2, 0xC2, 0x30], modes, FEAT_FMA4).is_none());
    assert!(decode_map(&[0x8F, 0xE8, 0x70, 0xA2, 0xC2, 0x30], modes, FEAT_AVX).is_none());
    assert!(decode_map(&[0x8F, 0xE9, 0x60, 0x01, 0xC9], modes, FEAT_AVX).is_none());
    assert!(
        decode_map(
            &[0x8F, 0xEA, 0x78, 0x10, 0xD9, 0x44, 0x33, 0x22, 0x11],
            modes,
            FEAT_XOP
        )
        .is_none()
    );
    // legacy REX+XOP と LOCK+XOP は #UD。POP への後退はしない。
    assert!(decode_map(&[0x40, 0x8F, 0xE8, 0x70, 0xA2, 0xC2, 0x30], modes, FEAT_XOP).is_none());
    assert!(decode_map(&[0xF0, 0x8F, 0xE8, 0x70, 0xA2, 0xC2, 0x30], modes, FEAT_XOP).is_none());
}

#[test]
fn apx_decode() {
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    // REX2（D5 payload）。payload = [M0 R4 X4 B4 | W R X B]。
    // REX2 自体が APX 機能なので apx なしでは #UD。
    assert!(decode_map(&[0xD5, 0x50, 0x01, 0xC8], modes, 0).is_none());
    // addl %r17d,%r16d = D5 50 01 C8（R4=1,B4=1 → reg=17, rm=16）。
    let d = decode_map(&[0xD5, 0x50, 0x01, 0xC8], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::AddEvGv);
    assert_eq!(crate::decode::reg(&d).0, 17);
    assert_eq!(crate::decode::rm_reg(&d).0, 16);
    // REX2.B4 拡張のベースレジスタ: addq (%r21),%rax =
    // D5 18 03 45 00（B4=1, r/m=5 mod=01 → [r21+disp8]）。
    let d = decode_map(&[0xD5, 0x18, 0x03, 0x45, 0x00], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::AddGvEv);
    // REX2.M0=1 は 0F マップへの暗黙ディスパッチ。
    // cmovaeq %r17,%r16 = D5 D8 43 C1、imulq %r18,%r17 = D5 D8 AF CA。
    let legacy = FEAT_I186 | FEAT_CMOV | FEAT_APX;
    let d = decode_map(&[0xD5, 0xD8, 0x43, 0xC1], modes, legacy).unwrap();
    assert_eq!(d.insn, Insn::CmovjaeGvEv);
    assert_eq!(crate::decode::reg(&d).0, 16);
    assert_eq!(crate::decode::rm_reg(&d).0, 17);
    let d = decode_map(&[0xD5, 0xD8, 0xAF, 0xCA], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::ImulGvEv);
    // REX2 + グループ: shlq $3,%r18（C1 /4）・incq %r19（FF /0）・
    // notq %r22 / negq %r23（F7 /2 /3）。
    let d = decode_map(&[0xD5, 0x18, 0xC1, 0xE2, 0x03], modes, legacy).unwrap();
    assert_eq!(d.insn, Insn::ShlEvIb);
    assert_eq!(crate::decode::rm_reg(&d).0, 18);
    assert_eq!(d.imm, 3);
    let d = decode_map(&[0xD5, 0x18, 0xFF, 0xC3], modes, legacy).unwrap();
    assert_eq!(d.insn, Insn::IncEv);
    assert_eq!(crate::decode::rm_reg(&d).0, 19);
    let d = decode_map(&[0xD5, 0x18, 0xF7, 0xD6], modes, legacy).unwrap();
    assert_eq!(d.insn, Insn::NotEv);
    assert_eq!(crate::decode::rm_reg(&d).0, 22);
    let d = decode_map(&[0xD5, 0x18, 0xF7, 0xDF], modes, legacy).unwrap();
    assert_eq!(d.insn, Insn::NegEv);
    assert_eq!(crate::decode::rm_reg(&d).0, 23);
    // REX2 は 64 ビットモード専用・LOCK+REX2 は #UD。REX2 後の
    // VEX/EVEX バイトは接頭辞にならない。
    // 32 ビットモードの D5 は AAD（REX2 ではない）。
    let modes32 = MODE_OPD_O32 << MODE_OPD_SHIFT | MODE_ADR_A32 << MODE_ADR_SHIFT;
    let d = decode_map(&[0xD5, 0x50, 0x01, 0xC8], modes32, 0).unwrap();
    assert!(matches!(d.insn, Insn::AadIb));
    assert!(decode_map(&[0xF0, 0xD5, 0x50, 0x01, 0xC8], modes, FEAT_APX).is_none());
    assert!(
        decode_map(
            &[0xD5, 0x40, 0x62, 0xF1, 0x7E, 0x48, 0x6F, 0xC1],
            modes,
            FEAT_AVX512F | FEAT_APX,
        )
        .is_none()
    );
    // EVEX map4 昇格形。subl %r26d,%r25d,%r24d = 62 4C 3C 10 29 D1。
    // P2.4=ND → vvvv（=8, r24）が新宛先。
    let d = decode_map(&[0x62, 0x4C, 0x3C, 0x10, 0x29, 0xD1], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::SubEvGv);
    assert!(d.ndd && !d.nf);
    assert_eq!(d.vex_v, 24);
    assert_eq!(crate::decode::reg(&d).0, 26);
    assert_eq!(crate::decode::rm_reg(&d).0, 25);
    // P2.2=NF（旗更新抑制）。
    let d = decode_map(&[0x62, 0x4C, 0x3C, 0x14, 0x29, 0xD1], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::SubEvGv);
    assert!(d.ndd && d.nf);
    // apx ゲートなし・z=1・L'L!=0・P2.1-0!=0 は #UD。
    assert!(decode_map(&[0x62, 0x4C, 0x3C, 0x10, 0x29, 0xD1], modes, 0).is_none());
    assert!(decode_map(&[0x62, 0x4C, 0x3C, 0x90, 0x29, 0xD1], modes, FEAT_APX).is_none());
    assert!(decode_map(&[0x62, 0x4C, 0x3C, 0x30, 0x29, 0xD1], modes, FEAT_APX).is_none());
    assert!(decode_map(&[0x62, 0x4C, 0x3C, 0x11, 0x29, 0xD1], modes, FEAT_APX).is_none());
    // CCMPscc/CTESTscc。`62 4C 14 0B 39 D1` は P1.vvvv=0010
    // （dfv=ZF）、P2=0000_1011（ND=0・scc=F）の条件付き CMP。
    let d = decode_map(&[0x62, 0x4C, 0x14, 0x0B, 0x39, 0xD1], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::CcmpsccEvGv);
    assert!(!d.ndd);
    assert_eq!(d.vex_v & 0xF, 0xD, "dfv=2 は反転後 d");
    assert_eq!(d.evex_aaa, 3);
    // scc=T（1010）の CTEST（F7 /0, imm32 付き）。
    let d = decode_map(
        &[0x62, 0x4C, 0x14, 0x0A, 0xF7, 0xC1, 1, 0, 0, 0],
        modes,
        FEAT_APX,
    )
    .unwrap();
    assert_eq!(d.insn, Insn::CtestsccEvI);
    assert_eq!(d.imm, 1);
    // ND=1 は CCMP/CTEST では #UD（CMP/TEST の通常昇格形はない）。
    assert!(decode_map(&[0x62, 0x4C, 0x14, 0x1B, 0x39, 0xD1], modes, FEAT_APX).is_none());
    // PUSH2（FF /6, ND 必須）・POP2（8F /0）。
    // push2 %r13,%r12 = 62 D4 1C 18 FF F5、push2p は W=1（P1=9C）。
    let d = decode_map(&[0x62, 0xD4, 0x1C, 0x18, 0xFF, 0xF5], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::Push2Ev);
    assert!(d.ndd);
    assert_eq!(crate::decode::rm_reg(&d).0, 13);
    assert_eq!(d.vex_v, 12);
    let d = decode_map(&[0x62, 0xD4, 0x9C, 0x18, 0xFF, 0xF5], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::Push2pEv);
    // pop2/pop2p（8F /0）。
    let d = decode_map(&[0x62, 0xD4, 0x1C, 0x18, 0x8F, 0xC5], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::Pop2Ev);
    let d = decode_map(&[0x62, 0xD4, 0x9C, 0x18, 0x8F, 0xC5], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::Pop2pEv);
    // ND=0 の PUSH2/POP2 は #UD。
    assert!(decode_map(&[0x62, 0xD4, 0x1C, 0x08, 0xFF, 0xF5], modes, FEAT_APX).is_none());
    assert!(decode_map(&[0x62, 0xD4, 0x1C, 0x08, 0x8F, 0xC5], modes, FEAT_APX).is_none());
    // PUSH2/POP2 は mod=11 と pp=00 が必須。
    assert!(decode_map(&[0x62, 0xD4, 0x1C, 0x18, 0xFF, 0x75, 0x00], modes, FEAT_APX).is_none());
    assert!(decode_map(&[0x62, 0xD4, 0x1D, 0x18, 0xFF, 0xF5], modes, FEAT_APX).is_none());
    // ND=0 形は vvvv 未使用（格納 1111 → 反転後 0）を要求。
    // ~vvvv=0111（反転後 8）で ND=0 は #UD。
    assert!(decode_map(&[0x62, 0x4C, 0x3C, 0x00, 0x29, 0xD1], modes, FEAT_APX).is_none());
    // NDD 可能な昇格形は ND=0 が #UD（vvvv 未使用でも受理
    // しない。XED 実測）。ND=0 の昇格形が必要な EGPR アクセスは
    // REX2 側の 2 被演算子形が担う。
    assert!(decode_map(&[0x62, 0x4C, 0x7C, 0x08, 0x29, 0xD1], modes, FEAT_APX).is_none());
    // NF は対象命令でのみ受理。ADC（0x10 系）は NF 不可で
    // NF=1 は #UD。NOT（F7 /2）も NF 不可。
    assert!(decode_map(&[0x62, 0x4C, 0x3C, 0x14, 0x11, 0xD1], modes, FEAT_APX).is_none());
    assert!(decode_map(&[0x62, 0x4C, 0x3C, 0x14, 0xF7, 0xD6], modes, FEAT_APX).is_none());
    // IMUL 即値形は ZU（ND=1 + vvvv 未使用）。reg=r17・rm=r18。
    let d = decode_map(&[0x62, 0xEC, 0xFC, 0x18, 0x6B, 0xCA, 0x05], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::ImulGvEvIb);
    assert!(d.ndd && d.vex_v == 0);
    assert_eq!(crate::decode::reg(&d).0, 17);
    assert_eq!(crate::decode::rm_reg(&d).0, 18);
    // ZU 形は vvvv がレジスタを指すと #UD（ND=1 + ~vvvv!=1111）。
    assert!(decode_map(&[0x62, 0xEC, 0x3C, 0x18, 0x6B, 0xCA, 0x05], modes, FEAT_APX).is_none());
    // IMUL 即値形は ND=0 でも通常形として有効（ZU は ND=1 の選択）。
    let d = decode_map(&[0x62, 0xEC, 0xFC, 0x08, 0x6B, 0xCA, 0x05], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::ImulGvEvIb);
    assert!(!d.ndd && d.vex_v == 0);
    // SETcc（pp=F2、40+cc）。ND=0 は byte 書き、ND=1 は ZU。
    let d = decode_map(&[0x62, 0x4C, 0x7F, 0x08, 0x44, 0xD1], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::SetjeEb);
    assert!(!d.ndd && d.vex_v == 0);
    let d = decode_map(&[0x62, 0x4C, 0x7F, 0x18, 0x44, 0xD1], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::SetjeEb);
    assert!(d.ndd && d.vex_v == 0);
    assert_eq!(crate::decode::rm_reg(&d).0, 25);
    // CMOVcc/CFCMOVcc（pp=NP）。ND=1 では vvvv が NDD、ND=0 では
    // vvvv 未使用。NF はフォールト抑制・条件付きストアの選択子。
    let d = decode_map(&[0x62, 0x4C, 0x3C, 0x10, 0x44, 0xD1], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::CmovjeGvEv);
    assert!(d.ndd && !d.nf && d.vex_v == 24);
    let d = decode_map(&[0x62, 0x4C, 0x3C, 0x14, 0x44, 0xD1], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::CmovjeGvEv);
    assert!(d.ndd && d.nf);
    let d = decode_map(&[0x62, 0x4C, 0x7C, 0x08, 0x44, 0xD1], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::CmovjeGvEv);
    assert!(!d.ndd && !d.nf && d.vex_v == 0);
    let d = decode_map(&[0x62, 0x4C, 0x7C, 0x0C, 0x44, 0xD1], modes, FEAT_APX).unwrap();
    assert_eq!(d.insn, Insn::CmovjeGvEv);
    assert!(!d.ndd && d.nf && d.vex_v == 0);
    // pp=F2 形は vvvv 未使用固定。レジスタを指すと #UD。
    // ZU/通常とも vvvv が未使用でなければ #UD。
    assert!(decode_map(&[0x62, 0x4C, 0x3F, 0x18, 0x44, 0xD1], modes, FEAT_APX).is_none());
    // REX2 の予約行：primary の 0x7*/0xE* 行、map1 の 0x8* 行。
    assert!(decode_map(&[0xD5, 0x40, 0x70, 0x00], modes, FEAT_APX).is_none());
    assert!(decode_map(&[0xD5, 0x40, 0xE8, 0, 0, 0, 0], modes, FEAT_APX | FEAT_I186).is_none());
    assert!(
        decode_map(
            &[0xD5, 0x88, 0x84, 0xC0, 0, 0, 0, 0],
            modes,
            FEAT_APX | FEAT_I386
        )
        .is_none()
    );
    // REX2 の後は 0F エスケープを置けない（M0 でだけ表を選ぶ）。
    assert!(decode_map(&[0xD5, 0x00, 0x0F, 0xAF, 0xCA], modes, FEAT_APX).is_none());
    // REX2（ペイロード 0 でも）の後に VEX/EVEX は来ない。
    assert!(
        decode_map(
            &[0xD5, 0x00, 0xC4, 0xE1, 0x3C, 0x58, 0xC2],
            modes,
            FEAT_APX | FEAT_AVX
        )
        .is_none()
    );
}

#[test]
fn amx_decode() {
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    let tile = FEAT_AMX_TILE;
    // 設定系は vvvv がグループ選択子（ldtilecfg=0, sttilecfg=1）。
    // modrm.reg の値は使わない。
    let d = decode_map(&[0xC4, 0xE2, 0x78, 0x49, 0x00], modes, tile).unwrap();
    assert_eq!(d.insn, Insn::Ldtilecfg);
    let d = decode_map(&[0xC4, 0xE2, 0x79, 0x49, 0x00], modes, tile).unwrap();
    assert_eq!(d.insn, Insn::Sttilecfg);
    // TILERELEASE は C4 E2 78 49 C0 固定。
    let d = decode_map(&[0xC4, 0xE2, 0x78, 0x49, 0xC0], modes, tile).unwrap();
    assert_eq!(d.insn, Insn::Tilerelease);
    // TILEZERO は modrm.reg が tmm。tilezero %tmm3 = 49 D8。
    let d = decode_map(&[0xC4, 0xE2, 0x7B, 0x49, 0xD8], modes, tile).unwrap();
    assert_eq!(d.insn, Insn::Tilezero);
    // TILELOADD/STORED は sibmem（mod!=11 かつ r/m=100）限定。
    let d = decode_map(&[0xC4, 0xE2, 0x7B, 0x4B, 0x0C, 0x98], modes, tile).unwrap();
    assert_eq!(d.insn, Insn::Tileloadd);
    let d = decode_map(&[0xC4, 0xE2, 0x79, 0x4B, 0x0C, 0x98], modes, tile).unwrap();
    assert_eq!(d.insn, Insn::Tileloaddt1);
    // TILELOADDRS/T1 は MOVRS ではなく AMX-MOVRS にゲートする。
    let rs = tile | FEAT_AMX_MOVRS;
    let d = decode_map(&[0xC4, 0xE2, 0x7B, 0x4A, 0x0C, 0x98], modes, rs).unwrap();
    assert_eq!(d.insn, Insn::Tileloaddrs);
    let d = decode_map(&[0xC4, 0xE2, 0x79, 0x4A, 0x0C, 0x98], modes, rs).unwrap();
    assert_eq!(d.insn, Insn::Tileloaddrst1);
    assert!(
        decode_map(
            &[0xC4, 0xE2, 0x7B, 0x4A, 0x0C, 0x98],
            modes,
            tile | FEAT_MOVRS
        )
        .is_none(),
        "MOVRS only では AMX-MOVRS 形をデコードしない"
    );
    let d = decode_map(&[0xC4, 0xE2, 0x7A, 0x4B, 0x0C, 0x98], modes, tile).unwrap();
    assert_eq!(d.insn, Insn::Tilestored);
    // 非 SIB 形（r/m=000）は拒否。
    assert!(decode_map(&[0xC4, 0xE2, 0x7B, 0x4B, 0x08, 0x98], modes, tile).is_none());
    // mod=11 も拒否。
    assert!(decode_map(&[0xC4, 0xE2, 0x7B, 0x4B, 0xC8], modes, tile).is_none());
    // ドット積: dst=modrm.reg、src1=modrm.r/m、src2=vvvv。
    for (b2, op, want) in [
        (0x63u8, 0x5Eu8, Insn::Tdpbssd),
        (0x62, 0x5E, Insn::Tdpbsud),
        (0x61, 0x5E, Insn::Tdpbusd),
        (0x60, 0x5E, Insn::Tdpbuud),
        (0x62, 0x5C, Insn::Tdpbf16ps),
        (0x63, 0x5C, Insn::Tdpfp16ps),
        (0x61, 0x6C, Insn::Tcmmimfp16ps),
        (0x60, 0x6C, Insn::Tcmmrlfp16ps),
    ] {
        let feats = tile | FEAT_AMX_INT8 | FEAT_AMX_BF16 | FEAT_AMX_FP16 | FEAT_AMX_COMPLEX;
        let d = decode_map(&[0xC4, 0xE2, b2, op, 0xCA], modes, feats).unwrap();
        assert_eq!(d.insn, want, "{b2:02x} {op:02x}");
        assert_eq!(crate::decode::vvv_t(&d), 3);
    }
    // AMX-FP8 は VEX.128.MAP5.W0 FD。pp で FP8 型の組合せを選ぶ。
    for (b2, want) in [
        (0x60u8, Insn::Tdpbf8ps),
        (0x63, Insn::Tdpbhf8ps),
        (0x62, Insn::Tdphbf8ps),
        (0x61, Insn::Tdphf8ps),
    ] {
        let d = decode_map(&[0xC4, 0xE5, b2, 0xFD, 0xCA], modes, tile | FEAT_AMX_FP8).unwrap();
        assert_eq!(d.insn, want, "fp8 {b2:02x}");
    }
    assert!(decode_map(&[0xC4, 0xE5, 0x60, 0xFD, 0xCA], modes, tile).is_none());
    // 機能なしでは #UD。
    assert!(decode_map(&[0xC4, 0xE2, 0x63, 0x5E, 0xCA], modes, tile).is_none());
    assert!(decode_map(&[0xC4, 0xE2, 0x63, 0x5C, 0xCA], modes, tile).is_none());
    // TILEMOVROW read/TCVTROW は AMX-AVX512 と ACE の OR ゲート。
    // write/column は ACE 専用。
    let rowread = &[0x62, 0xF3, 0x7D, 0x48, 0x07, 0xC1, 0x03];
    let rowwrite = &[0x62, 0xF3, 0xFD, 0x48, 0x07, 0xCA, 0x04];
    let cvtrow = &[0x62, 0xF3, 0x7E, 0x48, 0x07, 0xC1, 0x02];
    assert_eq!(
        decode_map(rowread, modes, FEAT_AMX_AVX512 | FEAT_AMX_TILE).map(|d| d.insn),
        Some(Insn::TilemovrowRImm)
    );
    assert_eq!(
        decode_map(cvtrow, modes, FEAT_AMX_AVX512 | FEAT_AMX_TILE).map(|d| d.insn),
        Some(Insn::Tcvtrowd2psImm)
    );
    // GPR 行番号形も同じ OR ゲート。vvvv=1111b はエンコード上
    // eax を指す。
    assert_eq!(
        decode_map(
            &[0x62, 0xF2, 0x7D, 0x48, 0x4A, 0xC1],
            modes,
            FEAT_AMX_AVX512 | FEAT_AMX_TILE
        )
        .map(|d| d.insn),
        Some(Insn::TilemovrowRGpr)
    );
    assert_eq!(
        decode_map(
            &[0x62, 0xF2, 0x7E, 0x48, 0x4A, 0xC1],
            modes,
            FEAT_AMX_AVX512 | FEAT_AMX_TILE
        )
        .map(|d| d.insn),
        Some(Insn::Tcvtrowd2psGpr)
    );
    assert!(decode_map(rowread, modes, 0).is_none());
    assert!(decode_map(rowwrite, modes, FEAT_AMX_AVX512 | FEAT_AMX_TILE).is_none());
    let ace = FEAT_ACE | FEAT_AVX512F;
    assert_eq!(
        decode_map(rowread, modes, ace).map(|d| d.insn),
        Some(Insn::TilemovrowRImm)
    );
    assert_eq!(
        decode_map(rowwrite, modes, ace).map(|d| d.insn),
        Some(Insn::TilemovrowWImm)
    );
    // ACE v2 optional の IEEE outer product。TOP1PS は NP/W0、
    // TOP1PD は F2/W1。{er} 形では EVEX.b=1 のレジスタ形で LL を
    // rounding control として受理する。
    let ps = &[0x62, 0xF2, 0x7C, 0x48, 0x48, 0xF1];
    let pd = &[0x62, 0xF2, 0xFF, 0x48, 0x48, 0xEA];
    assert_eq!(
        decode_map(ps, modes, FEAT_ACE_OP_FP32 | FEAT_AVX512F).map(|d| d.insn),
        Some(Insn::Top1ps)
    );
    assert_eq!(
        decode_map(pd, modes, FEAT_ACE_OP_FP64 | FEAT_AVX512F).map(|d| d.insn),
        Some(Insn::Top1pd)
    );
    assert!(decode_map(ps, modes, FEAT_ACE_V2 | FEAT_AVX512F).is_none());
    assert!(decode_map(pd, modes, FEAT_ACE_V2 | FEAT_AVX512F).is_none());
    let d = decode_map(
        &[0x62, 0xF2, 0x7C, 0x58, 0x48, 0xF1],
        modes,
        FEAT_ACE_OP_FP32 | FEAT_AVX512F,
    )
    .unwrap();
    assert_eq!((d.insn, d.evex_b, d.evex_ll), (Insn::Top1ps, true, 2));
    // 32 ビットモードでは #UD。
    let m32 = (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A32 << MODE_ADR_SHIFT);
    assert!(
        decode_map(
            &[0xC4, 0xE2, 0x63, 0x5E, 0xCA],
            m32,
            FEAT_AMX_TILE | FEAT_AMX_INT8
        )
        .is_none()
    );
}
#[test]
fn avx10_decode() {
    let modes = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
    // avx10_2 の依存連鎖（avx10 → avx512f/bw/cd/dq/vl）も立てる。
    let f = FEAT_AVX10_2
        | FEAT_AVX10_3
        | FEAT_AVX10_V2_AUX
        | FEAT_AVX10_VPMLDSABFLYDQ
        | FEAT_AVX10
        | FEAT_AVX512F
        | FEAT_AVX512BW
        | FEAT_AVX512CD
        | FEAT_AVX512DQ
        | FEAT_AVX512VL;
    // VADDBF16: EVEX.66.0F.W0 58。xmm（L'L=00）と ymm（L'L=01）。
    let d = decode_map(&[0x62, 0xF5, 0x5D, 0x08, 0x58, 0xDD], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vaddbf16XvHvWv);
    assert_eq!(d.evex_ll, 0);
    let d = decode_map(&[0x62, 0xF5, 0x5D, 0x28, 0x58, 0xDD], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vaddbf16XvHvWv);
    assert_eq!(d.evex_ll, 1);
    // W=1 は VADDPD 側の項目（avx512f ゲート）が取る。
    assert!(decode_map(&[0x62, 0xF5, 0x5D, 0x88, 0x58, 0xDD], modes, f).is_none());
    // VSQRTBF16: 単項（vvvv=1111b 必須）・m16bcst。
    let d = decode_map(&[0x62, 0xF5, 0x7D, 0x38, 0x51, 0x13], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vsqrtbf16XvWv);
    assert!(d.evex_b);
    // BF16 FMA: EVEX.NP.MAP6.W0 98/BC。
    let d = decode_map(&[0x62, 0xF6, 0x74, 0x28, 0x98, 0xC2], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vfmadd132bf16XvHvWv);
    let d = decode_map(&[0x62, 0xF6, 0x5C, 0x28, 0xBC, 0xDD], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vfnmadd231bf16XvHvWv);
    // VCVT[,T]PH2I[,U]BS: NP.MAP5.68/69/6A/6B。
    for (bytes, insn) in [
        ([0x62, 0xF5, 0x7C, 0x28, 0x68, 0xC2], Insn::Vcvttph2ibsXvWv),
        ([0x62, 0xF5, 0x7C, 0x28, 0x69, 0xC2], Insn::Vcvtph2ibsXvWv),
        ([0x62, 0xF5, 0x7C, 0x28, 0x6A, 0xC2], Insn::Vcvttph2iubsXvWv),
        ([0x62, 0xF5, 0x7C, 0x28, 0x6B, 0xC2], Insn::Vcvtph2iubsXvWv),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap();
        assert_eq!(d.insn, insn);
    }
    // VCVT[,T]PS2I[,U]BS: 66.MAP5.68/69/6A/6B。
    for (bytes, insn) in [
        ([0x62, 0xF5, 0x7D, 0x28, 0x68, 0xC2], Insn::Vcvttps2ibsXvWv),
        ([0x62, 0xF5, 0x7D, 0x28, 0x69, 0xC2], Insn::Vcvtps2ibsXvWv),
        ([0x62, 0xF5, 0x7D, 0x28, 0x6A, 0xC2], Insn::Vcvttps2iubsXvWv),
        ([0x62, 0xF5, 0x7D, 0x28, 0x6B, 0xC2], Insn::Vcvtps2iubsXvWv),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap();
        assert_eq!(d.insn, insn);
    }
    // VCVTT{SD,SS}2{S,US}IS: scalar、LLIG、GPR 宛先。
    for (bytes, insn) in [
        ([0x62, 0xF5, 0x7F, 0x08, 0x6D, 0xC2], Insn::Vcvttsd2sisGvWv),
        ([0x62, 0xF5, 0x7F, 0x08, 0x6C, 0xC2], Insn::Vcvttsd2usisGvWv),
        ([0x62, 0xF5, 0x7E, 0x08, 0x6D, 0xC2], Insn::Vcvttss2sisGvWv),
        ([0x62, 0xF5, 0x7E, 0x08, 0x6C, 0xC2], Insn::Vcvttss2usisGvWv),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap();
        assert_eq!(d.insn, insn);
    }
    // VCVTT{PD,PS}2{D,Q,UD,UQ}S: MAP5.6C/6D、pp/W で型を分ける。
    for (bytes, insn) in [
        ([0x62, 0xF5, 0xFC, 0x28, 0x6D, 0xC2], Insn::Vcvttpd2dqsXvWv),
        ([0x62, 0xF5, 0xFD, 0x28, 0x6D, 0xC2], Insn::Vcvttpd2qqsXvWv),
        ([0x62, 0xF5, 0xFC, 0x28, 0x6C, 0xC2], Insn::Vcvttpd2udqsXvWv),
        ([0x62, 0xF5, 0xFD, 0x28, 0x6C, 0xC2], Insn::Vcvttpd2uqqsXvWv),
        ([0x62, 0xF5, 0x7C, 0x28, 0x6D, 0xC2], Insn::Vcvttps2dqsXvWv),
        ([0x62, 0xF5, 0x7D, 0x28, 0x6D, 0xC2], Insn::Vcvttps2qqsXvWv),
        ([0x62, 0xF5, 0x7C, 0x28, 0x6C, 0xC2], Insn::Vcvttps2udqsXvWv),
        ([0x62, 0xF5, 0x7D, 0x28, 0x6C, 0xC2], Insn::Vcvttps2uqqsXvWv),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap();
        assert_eq!(d.insn, insn);
    }
    // VCVT[,T]BF162I[,U]BS: MAP5.68/69/6A/6B。
    for (bytes, insn) in [
        (
            [0x62, 0xF5, 0x7F, 0x28, 0x68, 0xC2],
            Insn::Vcvttbf162ibsXvWv,
        ),
        ([0x62, 0xF5, 0x7F, 0x28, 0x69, 0xC2], Insn::Vcvtbf162ibsXvWv),
        (
            [0x62, 0xF5, 0x7F, 0x28, 0x6A, 0xC2],
            Insn::Vcvttbf162iubsXvWv,
        ),
        (
            [0x62, 0xF5, 0x7F, 0x28, 0x6B, 0xC2],
            Insn::Vcvtbf162iubsXvWv,
        ),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap();
        assert_eq!(d.insn, insn);
    }
    // VMINMAXSH/SS/SD: 0F3A.53、scalar/LLIG。
    let d = decode_map(&[0x62, 0xF3, 0x74, 0x28, 0x53, 0xC2, 0x00], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VminmaxshXvHvWvIb);
    let d = decode_map(&[0x62, 0xF3, 0x75, 0x28, 0x53, 0xC2, 0x00], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VminmaxssXvHvWvIb);
    let d = decode_map(&[0x62, 0xF3, 0xF5, 0x28, 0x53, 0xC2, 0x00], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VminmaxsdXvHvWvIb);
    // VMINMAXPH/PS/PD: 0F3A.52、pp/W で要素幅を分ける。
    let d = decode_map(&[0x62, 0xF3, 0x74, 0x28, 0x52, 0xC2, 0x00], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VminmaxphXvHvWvIb);
    let d = decode_map(&[0x62, 0xF3, 0x75, 0x28, 0x52, 0xC2, 0x00], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VminmaxpsXvHvWvIb);
    let d = decode_map(&[0x62, 0xF3, 0xF5, 0x28, 0x52, 0xC2, 0x00], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VminmaxpdXvHvWvIb);
    // VMPSADBW: EVEX.F3.0F3A.W0 42 /r /ib。
    let d = decode_map(&[0x62, 0xF3, 0x76, 0x28, 0x42, 0xC2, 0x00], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VmpsadbwXvHvWvIb);
    // VPMLDSABFLYDQ: EVEX.66.0F3A.W1 DC /r ib。
    let d = decode_map(&[0x62, 0xF3, 0xF5, 0x08, 0xDC, 0xC2, 0x00], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VpmldsabflydqXvHvWvIb);
    assert_eq!(d.imm, 0);
    // AVX10.2 EVEX VNNI: 0F38.50/51/D2/D3。
    for (bytes, insn) in [
        ([0x62, 0xF2, 0x77, 0x28, 0x50, 0xC2], Insn::VpdpbssdXvHvWv),
        ([0x62, 0xF2, 0x77, 0x28, 0x51, 0xC2], Insn::VpdpbssdsXvHvWv),
        ([0x62, 0xF2, 0x76, 0x28, 0x50, 0xC2], Insn::VpdpbsudXvHvWv),
        ([0x62, 0xF2, 0x76, 0x28, 0x51, 0xC2], Insn::VpdpbsudsXvHvWv),
        ([0x62, 0xF2, 0x74, 0x28, 0x50, 0xC2], Insn::VpdpbuudXvHvWv),
        ([0x62, 0xF2, 0x74, 0x28, 0x51, 0xC2], Insn::VpdpbuudsXvHvWv),
        ([0x62, 0xF2, 0x76, 0x28, 0xD2, 0xC2], Insn::VpdpwsudXvHvWv),
        ([0x62, 0xF2, 0x76, 0x28, 0xD3, 0xC2], Insn::VpdpwsudsXvHvWv),
        ([0x62, 0xF2, 0x75, 0x28, 0xD2, 0xC2], Insn::VpdpwusdXvHvWv),
        ([0x62, 0xF2, 0x75, 0x28, 0xD3, 0xC2], Insn::VpdpwusdsXvHvWv),
        ([0x62, 0xF2, 0x74, 0x28, 0xD2, 0xC2], Insn::VpdpwuudXvHvWv),
        ([0x62, 0xF2, 0x74, 0x28, 0xD3, 0xC2], Insn::VpdpwuudsXvHvWv),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap();
        assert_eq!(d.insn, insn);
    }
    // VCVTBIASPH2FP8: BF8 は 0F38.74、BF8S/HF8/HF8S は MAP5.74/18/1B。
    let d = decode_map(&[0x62, 0xF2, 0x74, 0x28, 0x74, 0xC2], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvtbiasph2bf8XvHvWv);
    let d = decode_map(&[0x62, 0xF5, 0x74, 0x28, 0x74, 0xC2], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvtbiasph2bf8sXvHvWv);
    let d = decode_map(&[0x62, 0xF5, 0x74, 0x28, 0x18, 0xC2], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvtbiasph2hf8XvHvWv);
    let d = decode_map(&[0x62, 0xF5, 0x74, 0x28, 0x1B, 0xC2], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvtbiasph2hf8sXvHvWv);
    // VDPPHPS: EVEX.NP.0F38.W0 52。
    let d = decode_map(&[0x62, 0xF2, 0x74, 0x28, 0x52, 0xC2], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VdpphpsXvHvWv);
    // VCVTHF82PH: EVEX.F2.MAP5.W0 1E。
    let d = decode_map(&[0x62, 0xF5, 0x7F, 0x28, 0x1E, 0xC1], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvthf82phXvWv);
    // AVX10.3 BF16→FP8: 0F38/MAP5 の W1 形。
    for (bytes, insn) in [
        ([0x62, 0xF2, 0xFE, 0x28, 0x74, 0xC2], Insn::Vcvtbf162bf8XvWv),
        (
            [0x62, 0xF2, 0xFF, 0x28, 0x74, 0xC2],
            Insn::Vcvt2bf162bf8XvHvWv,
        ),
        (
            [0x62, 0xF5, 0xFE, 0x28, 0x74, 0xC2],
            Insn::Vcvtbf162bf8sXvWv,
        ),
        (
            [0x62, 0xF5, 0xFF, 0x28, 0x74, 0xC2],
            Insn::Vcvt2bf162bf8sXvHvWv,
        ),
        ([0x62, 0xF5, 0xFE, 0x28, 0x18, 0xC2], Insn::Vcvtbf162hf8XvWv),
        (
            [0x62, 0xF5, 0xFF, 0x28, 0x18, 0xC2],
            Insn::Vcvt2bf162hf8XvHvWv,
        ),
        (
            [0x62, 0xF5, 0xFE, 0x28, 0x1B, 0xC2],
            Insn::Vcvtbf162hf8sXvWv,
        ),
        (
            [0x62, 0xF5, 0xFF, 0x28, 0x1B, 0xC2],
            Insn::Vcvt2bf162hf8sXvHvWv,
        ),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap_or_else(|| panic!("no decode {bytes:02x?}"));
        assert_eq!(d.insn, insn);
    }
    // AVX10_V2_AUX FP32↔FP8: MAP5 36/38/39/3A/3B。
    for (bytes, insn) in [
        ([0x62, 0xF5, 0x7E, 0x28, 0x39, 0xC2], Insn::Vcvtps2bf8XvWv),
        ([0x62, 0xF5, 0x7E, 0x28, 0x3B, 0xC2], Insn::Vcvtps2bf8sXvWv),
        ([0x62, 0xF5, 0x7E, 0x28, 0x38, 0xC2], Insn::Vcvtps2hf8XvWv),
        ([0x62, 0xF5, 0x7E, 0x28, 0x3A, 0xC2], Insn::Vcvtps2hf8sXvWv),
        ([0x62, 0xF5, 0x7D, 0x28, 0x38, 0xC2], Insn::Vcvtrops2hf8XvWv),
        (
            [0x62, 0xF5, 0x7D, 0x28, 0x3A, 0xC2],
            Insn::Vcvtrops2hf8sXvWv,
        ),
        (
            [0x62, 0xF5, 0x74, 0x28, 0x39, 0xC2],
            Insn::Vcvtbiasps2bf8XvHvWv,
        ),
        ([0x62, 0xF5, 0xFC, 0x28, 0x36, 0xC2], Insn::Vcvtbf82psXvWv),
        ([0x62, 0xF5, 0x7C, 0x28, 0x36, 0xC2], Insn::Vcvthf82psXvWv),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap_or_else(|| panic!("no decode {bytes:02x?}"));
        assert_eq!(d.insn, insn);
    }
    // AVX10_V2_AUX sub-byte conversion / unpack / symmetric saturation。
    for (bytes, insn) in [
        ([0x62, 0xF5, 0xFE, 0x08, 0x3D, 0xC2], Insn::Vcvtbf82bf4sWvXv),
        ([0x62, 0xF5, 0x7E, 0x08, 0x3D, 0xC2], Insn::Vcvthf82bf4sWvXv),
        ([0x62, 0xF5, 0x7C, 0x08, 0x37, 0xC2], Insn::Vcvtbf42hf8XvWv),
        ([0x62, 0xF5, 0xFE, 0x08, 0x3E, 0xC2], Insn::Vcvtbf82bf6sXvWv),
        ([0x62, 0xF5, 0x7E, 0x08, 0x3C, 0xC2], Insn::Vcvthf82hf6sXvWv),
        ([0x62, 0xF5, 0xFD, 0x08, 0x37, 0xC2], Insn::Vcvtbf62hf8XvWv),
        ([0x62, 0xF5, 0x7D, 0x08, 0x37, 0xC2], Insn::Vcvthf62hf8XvWv),
        ([0x62, 0xF2, 0x7E, 0x08, 0x41, 0xC2], Insn::VpmovssdbWvXv),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap_or_else(|| panic!("no decode {bytes:02x?}"));
        assert_eq!(d.insn, insn);
    }
    let d = decode_map(&[0x62, 0xF3, 0x7C, 0x08, 0x3D, 0xC2, 0x08], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VunpackbXvWvIb);
    // AVX10_BMM: EVEX.MAP6 80/81。
    for (bytes, insn) in [
        (
            [0x62, 0xF6, 0x74, 0x28, 0x80, 0xC2],
            Insn::Vbmacor16x16x16XvHvWv,
        ),
        (
            [0x62, 0xF6, 0xF4, 0x28, 0x80, 0xC2],
            Insn::Vbmacxor16x16x16XvHvWv,
        ),
        ([0x62, 0xF6, 0x7C, 0x08, 0x81, 0xC2], Insn::VbitrevXvWv),
    ] {
        let d = decode_map(&bytes, modes, f | FEAT_AVX10_BMM).unwrap();
        assert_eq!(d.insn, insn);
    }
    // AVX10.3 VPINTERLEAVE: EVEX.66.MAP6.W0 60/61/68/69。
    for (bytes, insn) in [
        (
            [0x62, 0xF6, 0x75, 0x28, 0x60, 0xC2],
            Insn::VpinterleavelbXvHvWv,
        ),
        (
            [0x62, 0xF6, 0x75, 0x28, 0x68, 0xC2],
            Insn::VpinterleavehbXvHvWv,
        ),
        (
            [0x62, 0xF6, 0x75, 0x28, 0x61, 0xC2],
            Insn::VpinterleavelwXvHvWv,
        ),
        (
            [0x62, 0xF6, 0x75, 0x28, 0x69, 0xC2],
            Insn::VpinterleavehwXvHvWv,
        ),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap();
        assert_eq!(d.insn, insn);
    }
    // AVX10.3 FP16/BF16→FP4/INT4: MAP5 75/76/77。mask なし。
    for (bytes, insn) in [
        ([0x62, 0xF5, 0x7E, 0x28, 0x76, 0xC2], Insn::Vcvtph2bf4sXvWv),
        ([0x62, 0xF5, 0x7E, 0x28, 0x77, 0xC2], Insn::Vcvtph2snsXvWv),
        ([0x62, 0xF5, 0x7E, 0x28, 0x75, 0xC2], Insn::Vcvtph2unsXvWv),
        (
            [0x62, 0xF5, 0x77, 0x28, 0x76, 0xC2],
            Insn::Vcvt2ph2bf4sXvHvWv,
        ),
        (
            [0x62, 0xF5, 0x77, 0x28, 0x77, 0xC2],
            Insn::Vcvt2ph2snsXvHvWv,
        ),
        (
            [0x62, 0xF5, 0x77, 0x28, 0x75, 0xC2],
            Insn::Vcvt2ph2unsXvHvWv,
        ),
        (
            [0x62, 0xF5, 0x74, 0x28, 0x76, 0xC2],
            Insn::Vcvtbiasph2bf4sXvHvWv,
        ),
        (
            [0x62, 0xF5, 0xFE, 0x28, 0x76, 0xC2],
            Insn::Vcvtbf162bf4sXvWv,
        ),
        ([0x62, 0xF5, 0xFE, 0x28, 0x77, 0xC2], Insn::Vcvtbf162snsXvWv),
        ([0x62, 0xF5, 0xFE, 0x28, 0x75, 0xC2], Insn::Vcvtbf162unsXvWv),
        (
            [0x62, 0xF5, 0xF7, 0x28, 0x76, 0xC2],
            Insn::Vcvt2bf162bf4sXvHvWv,
        ),
        (
            [0x62, 0xF5, 0xF7, 0x28, 0x77, 0xC2],
            Insn::Vcvt2bf162snsXvHvWv,
        ),
        (
            [0x62, 0xF5, 0xF7, 0x28, 0x75, 0xC2],
            Insn::Vcvt2bf162unsXvHvWv,
        ),
        (
            [0x62, 0xF5, 0xF4, 0x28, 0x76, 0xC2],
            Insn::Vcvtbiasbf162bf4sXvHvWv,
        ),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap();
        assert_eq!(d.insn, insn);
    }
    // AVX10.3 BF16→UF8: MAP5.W1 16/17。
    for (bytes, insn) in [
        ([0x62, 0xF5, 0xFE, 0x28, 0x16, 0xC2], Insn::Vcvtbf162uf8XvWv),
        (
            [0x62, 0xF5, 0xFF, 0x28, 0x16, 0xC2],
            Insn::Vcvt2bf162uf8XvHvWv,
        ),
        (
            [0x62, 0xF5, 0xFE, 0x28, 0x17, 0xC2],
            Insn::Vcvtbf162uf8sXvWv,
        ),
        (
            [0x62, 0xF5, 0xFF, 0x28, 0x17, 0xC2],
            Insn::Vcvt2bf162uf8sXvHvWv,
        ),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap();
        assert_eq!(d.insn, insn);
    }
    // AVX10.3 bias 付き BF16→FP8: NP.W1。
    for (bytes, insn) in [
        (
            [0x62, 0xF2, 0xF4, 0x28, 0x74, 0xC2],
            Insn::Vcvtbiasbf162bf8XvHvWv,
        ),
        (
            [0x62, 0xF5, 0xF4, 0x28, 0x74, 0xC2],
            Insn::Vcvtbiasbf162bf8sXvHvWv,
        ),
        (
            [0x62, 0xF5, 0xF4, 0x28, 0x18, 0xC2],
            Insn::Vcvtbiasbf162hf8XvHvWv,
        ),
        (
            [0x62, 0xF5, 0xF4, 0x28, 0x1B, 0xC2],
            Insn::Vcvtbiasbf162hf8sXvHvWv,
        ),
    ] {
        let d = decode_map(&bytes, modes, f).unwrap();
        assert_eq!(d.insn, insn);
    }
    // AVX10.3 FP8→BF16: EVEX.F2.MAP5.W1/W0 1F。
    let d = decode_map(&[0x62, 0xF5, 0xFF, 0x28, 0x1F, 0xC1], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvtbf82bf16XvWv);
    let d = decode_map(&[0x62, 0xF5, 0x7F, 0x28, 0x1F, 0xC1], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvthf82bf16XvWv);
    // VMOVW: EVEX.128.F3.MAP5.W0 6E/7E scalar copy。
    let d = decode_map(&[0x62, 0xF5, 0x7E, 0x08, 0x6E, 0xC1], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VmovwXvWv);
    let d = decode_map(&[0x62, 0xF5, 0x7E, 0x08, 0x7E, 0xC1], modes, f).unwrap();
    assert_eq!(d.insn, Insn::VmovwWvXv);
    // VCOMISBF16: EVEX.66.MAP5.W0 2F scalar。
    let d = decode_map(&[0x62, 0xF5, 0x7D, 0x08, 0x2F, 0xC1], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcomisbf16XvWv);
    // VMINMAXBF16: EVEX.F2.0F3A.W0 52 /r ib。
    let d = decode_map(&[0x62, 0xF3, 0x77, 0x28, 0x52, 0xC2, 0x00], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vminmaxbf16XvHvWvIb);
    // VCVT2PS2PHX: EVEX.66.0F38.W0 67 /r。
    let d = decode_map(&[0x62, 0xF2, 0x75, 0x28, 0x67, 0xC2], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvt2ps2phxXvHvWv);
    // BF16 unary/scale: GETEXP/SCALEF は MAP6、RNDSCALE は 0F3A。
    let d = decode_map(&[0x62, 0xF6, 0x7C, 0x28, 0x42, 0xE8], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vgetexpbf16XvWv);
    let d = decode_map(&[0x62, 0xF6, 0x74, 0x28, 0x2C, 0xC2], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vscalefbf16XvHvWv);
    let d = decode_map(&[0x62, 0xF3, 0x7F, 0x28, 0x08, 0xFB, 0x00], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vrndscalebf16XvWvIb);
    // VCMPBF16/VFPCLASSBF16: EVEX.F2.0F3A.W0 C2/66 /r ib。
    let d = decode_map(&[0x62, 0xF3, 0x77, 0x28, 0xC2, 0xCA, 0x01], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcmpbf16KvHvWvIb);
    let d = decode_map(&[0x62, 0xF3, 0x7F, 0x28, 0x66, 0xD1, 0x03], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vfpclassbf16KvWvIb);
    // VDPBF16PS: EVEX.F3.0F38.W0 52。
    let d = decode_map(&[0x62, 0xF2, 0x6E, 0x48, 0x52, 0xCB], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vdpbf16psXvHvWv);
    // FP8 変換（半幅出力）。
    let d = decode_map(&[0x62, 0xF2, 0x7E, 0x28, 0x74, 0xC1], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvtph2bf8XvWv);
    let d = decode_map(&[0x62, 0xF5, 0x7E, 0x28, 0x18, 0xC1], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvtph2hf8XvWv);
    // マスク+ゼロイング。
    let d = decode_map(&[0x62, 0xF2, 0x7E, 0xC9, 0x74, 0xC1], modes, f).unwrap();
    assert_eq!((d.evex_aaa, d.evex_z), (1, true));
    // 2 ソース形。
    let d = decode_map(&[0x62, 0xF2, 0x6F, 0x48, 0x74, 0xCB], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvt2ph2bf8XvHvWv);
    // VCVTPH2BF8S: EVEX.F3.MAP5.W0 74（1 ソース飽和形）。
    let d = decode_map(&[0x62, 0xF5, 0x7E, 0x28, 0x74, 0xC1], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vcvtph2bf8sXvWv);
    // VDPBF16PS の m32bcst 形。
    let d = decode_map(&[0x62, 0xF2, 0x6E, 0x58, 0x52, 0x08], modes, f).unwrap();
    assert_eq!(d.insn, Insn::Vdpbf16psXvHvWv);
    assert!(d.evex_b);
    // フィーチャーなしは #UD。
    assert!(decode_map(&[0x62, 0xF5, 0x5D, 0x08, 0x58, 0xDD], modes, 0).is_none());
}
