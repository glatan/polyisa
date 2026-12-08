// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC のシフト・抽出・挿入・除算訂正・BCD および桁キャリ命令の実行テストである。

use crate::harness::{cb, env, gpr, psw_v, set_cb, set_gpr, set_q, set_sar, step};

#[test]
fn exec_extru_imm_extracts_low_bits() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_gpr(&mut env, 5, 0xdead_beef);
    // extru r5,31,8,r6（0xd0a6_1bf8: pos=31、len=8 → 下位 8 ビット）。
    step(&mut env, 0xd0a6_1bf8);
    assert_eq!(gpr(&mut env, 6), 0xef);
    // busybox で停止していた実例語: extru r25,31,8,r21。
    set_gpr(&mut env, 25, 0x1234);
    step(&mut env, 0xd335_1bf8);
    assert_eq!(gpr(&mut env, 21), 0x34);
    // extrs の符号拡張: pos=8、len=4 でフィールド最上位が 1。
    set_gpr(&mut env, 5, 0x0400_0000);
    step(&mut env, 0xd0a6_1d1c);
    assert_eq!(gpr(&mut env, 6), 0xffff_fff8);
    // 同じ形で符号ビット 0 → 0 拡張。
    set_gpr(&mut env, 5, 0x0080_0000);
    step(&mut env, 0xd0a6_1d1c);
    assert_eq!(gpr(&mut env, 6), 1);
}

#[test]
fn exec_extru_cond_nullifies_next() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    set_gpr(&mut env, 5, 0);
    // extru,= r5,31,8,r6（c=1、"="は Table 5-7 の index 1）。
    // res==0 → PSW.N で次の add が無効化される。
    step(&mut env, 0xd0a6_3bf8);
    assert_eq!(gpr(&mut env, 6), 0);
    step(&mut env, 0x0822_0603); // add r1,r2,r3 → 無効化
    assert_eq!(gpr(&mut env, 3), 0);
}

#[test]
fn exec_extr_sar_forms() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // ExtrSar（32 ビット可変）: pos=CR[11]&31。
    set_gpr(&mut env, 5, 0xdead_beef);
    set_sar(&mut env, 31);
    step(&mut env, 0xd0a6_1018); // extru r5,sar(len=8),r6
    assert_eq!(gpr(&mut env, 6), 0xef);
    // 左端を超える符号付き抽出は tlen=pos+1 で符号拡張する。
    // sar=2、len=8: r5 の bit31=1 が符号として上へ伸びる。
    set_gpr(&mut env, 5, 0x8000_0000);
    set_sar(&mut env, 2);
    step(&mut env, 0xd0a6_1418); // extrs r5,sar(len=8),r6
    assert_eq!(gpr(&mut env, 6), 0xffff_fffc);
    // ExtrSarD（64 ビット可変）: pos=CR[11]&63。
    set_gpr(&mut env, 5, 0xdead_beef_cafe);
    set_sar(&mut env, 63);
    step(&mut env, 0xd0a6_1218); // extrd,u r5,sar(len=8),r6
    assert_eq!(gpr(&mut env, 6), 0xfe);
}

#[test]
fn exec_extrd_imm() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // extrd,u r5,32,8,r6（pos=32 → cpos6=cat(1,0)=32）。
    // HP 位置 32..39 は LSB の bits 31..38 → 下位語の先頭バイト。
    set_gpr(&mut env, 5, 0x1122_3344_5566_7788);
    step(&mut env, 0xd8a6_0818);
    assert_eq!(gpr(&mut env, 6), 0x88);
    // extrd,s: フィールド最上位が符号として全体へ伸びる。
    set_gpr(&mut env, 5, 0xffff_ffff_ffff_ff80);
    step(&mut env, 0xd8a6_0c18);
    assert_eq!(gpr(&mut env, 6), 0xffff_ffff_ffff_ffff);
    // 符号ビット 0 → 0 拡張（field=0x7f、bits 31..37）。
    set_gpr(&mut env, 5, 0x7f << 31);
    step(&mut env, 0xd8a6_0c18);
    assert_eq!(gpr(&mut env, 6), 0x7f);
}

#[test]
fn exec_shrp_forms() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // ShrpSar（VSHD、32 ビット）: cat(r1{1..31},r2)>>sar の下位 32。
    set_gpr(&mut env, 1, 0xabcd_ef01);
    set_gpr(&mut env, 2, 0x2345_6789);
    set_sar(&mut env, 4);
    step(&mut env, 0xd041_0006); // shrp r2,r1,r6
    assert_eq!(gpr(&mut env, 6), 0x1234_5678);
    // 回転（r1=r2）でも同じ規則（32 ビットのローテート）。
    set_gpr(&mut env, 1, 0x1234_5678);
    set_gpr(&mut env, 2, 0x1234_5678);
    set_sar(&mut env, 8);
    step(&mut env, 0xd041_0006);
    assert_eq!(gpr(&mut env, 6), u64::from(0x1234_5678u32.rotate_right(8)));
    // ShrpSarD（SHRPD 可変）: cat(r1{1..63},r2)>>sar。
    set_gpr(&mut env, 1, 0x5555_5555_5555_5555);
    set_gpr(&mut env, 2, 0xaaaa_aaaa_aaaa_aaaa);
    set_sar(&mut env, 36);
    step(&mut env, 0xd041_0206);
    let want =
        (((0x5555_5555_5555_5555u128 & ((1 << 63) - 1)) << 64) | 0xaaaa_aaaa_aaaa_aaaau128) >> 36;
    assert_eq!(gpr(&mut env, 6), want as u64);
    // ShrpImm（SHD/SHRPW 固定）: sa=31-cpos。
    set_gpr(&mut env, 1, 0xf0f0_f0f0);
    set_gpr(&mut env, 2, 0x0f0f_0f0f);
    step(&mut env, 0xd041_0966); // shrp r2,r1,20,r6
    let want =
        ((((0xf0f0_f0f0u128 & ((1 << 31) - 1)) << 32) | 0x0f0f_0f0fu128) >> 20) & 0xffff_ffff;
    assert_eq!(gpr(&mut env, 6), want as u64);
    // ShrpImmD（SHRPD 固定）: sa=63-cpos6。
    step(&mut env, 0xd041_0766); // shrpd r2,r1,36,r6
    let want = (((0xf0f0_f0f0u128 & ((1 << 63) - 1)) << 64) | 0x0f0f_0f0fu128) >> 36;
    assert_eq!(gpr(&mut env, 6), want as u64);
}

#[test]
fn exec_dep_forms() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // DepSar（VDEP、nz=1 併合）: tpos=sar=20 → 下位 8 ビットを
    // LSB 位置 31-20=11 に挿入。
    set_gpr(&mut env, 6, 0x1234_5678);
    set_gpr(&mut env, 1, 0xab);
    set_sar(&mut env, 20);
    step(&mut env, 0xd4c1_0418); // dep r1,sar(len=8),r6
    assert_eq!(gpr(&mut env, 6), 0x1234_5678 & !(0xff << 11) | 0xab << 11);
    // sar=3 → tpos<len-1 は上端切り詰め（src 下位 4 ビットが最上端へ）。
    set_gpr(&mut env, 6, 0x1234_5678);
    set_sar(&mut env, 3);
    step(&mut env, 0xd4c1_0418);
    assert_eq!(gpr(&mut env, 6), 0xb234_5678);
    // DepSarD（DEPD 可変）: tpos=sar=40 → shl=23。
    set_gpr(&mut env, 6, 0x1122_3344_5566_7788);
    set_sar(&mut env, 40);
    step(&mut env, 0xd4c1_0618); // depd r1,sar(len=8),r6
    assert_eq!(
        gpr(&mut env, 6),
        0x1122_3344_5566_7788 & !(0xff << 23) | 0xab << 23
    );
}

#[test]
fn exec_dep_imm_forms() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // DepImm（DEP、nz=1）: p=11 → cpos=20 → 下位 8 ビットを
    // LSB 位置 20 に挿入。
    set_gpr(&mut env, 6, 0x1234_5678);
    set_gpr(&mut env, 1, 0xab);
    step(&mut env, 0xd4c1_0e98); // dep r1,11,8,r6
    assert_eq!(gpr(&mut env, 6), 0x1ab4_5678);
    // ZDEP（nz=0）は併合先を 0 化してから挿入。
    step(&mut env, 0xd4c1_0a98); // zdep r1,11,8,r6
    assert_eq!(gpr(&mut env, 6), 0xab << 20);
    // DepImmD（DEPD 固定）: pos=32 → cpos6=31 → 下位 8 ビットを
    // LSB 位置 31 に挿入。
    set_gpr(&mut env, 6, 0x1122_3344_5566_7788);
    step(&mut env, 0xf0c1_07f8); // depd r1,32,8,r6
    assert_eq!(
        gpr(&mut env, 6),
        0x1122_3344_5566_7788 & !(0xffu64 << 31) | 0xabu64 << 31
    );
}

#[test]
fn exec_depi_forms() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // DepiSar（VDEPI、nz=1、d=0）: 符号拡張即値の下位 len を挿入。
    set_gpr(&mut env, 6, 0x1234_5678);
    set_sar(&mut env, 20);
    step(&mut env, 0xd4df_1418); // depi -1,sar(len=8),r6
    assert_eq!(gpr(&mut env, 6), 0x1234_5678 & !(0xff << 11) | 0xff << 11);
    // DepiImm nz=0（ZDEPI）: -1 の下位 16 ビットを p=8 に置く。
    step(&mut env, 0xd4df_1af0); // depi -1,8,16,r6
    assert_eq!(gpr(&mut env, 6), 0xff80_0000);
    // DepiImm nz=1（DEPI）: +5 を併合挿入。
    set_gpr(&mut env, 6, 0x00ff_ffff);
    step(&mut env, 0xd4ca_1ef0); // depi 5,8,16,r6
    assert_eq!(gpr(&mut env, 6), 0x00ff_ffff & !(0xffff << 23) | 5 << 23);
    // DepiImmD（DEPDI 固定）: +3 を pos=32（LSB 31）に。
    step(&mut env, 0xf4c6_03f8); // depdi 3,32,8,r6
    assert_eq!(gpr(&mut env, 6), 3u64 << 31);
}

#[test]
fn exec_ds_add_path_consumes_cb8() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // 語の桁キャリ C/B{8}（cb の bit28）を add で立てる:
    // 0x8000_0000 + 0x8000_0000 は bit32 へのキャリを生じる。
    set_gpr(&mut env, 4, 0x8000_0000);
    set_gpr(&mut env, 5, 0x8000_0000);
    step(&mut env, 0x0885_0606); // add r4,r5,r6
    assert_eq!(cb(&mut env), 1 << 28);
    // ds r2,r1,r3（PSW.V=0 → 加算側）。partial = (r1<<1)|cb8
    // = (4<<1)|1 = 9、dest = 9 + 2 = 0xB。
    set_gpr(&mut env, 1, 4);
    set_gpr(&mut env, 2, 2);
    step(&mut env, 0x0841_0443); // ds r2,r1,r3
    assert_eq!(gpr(&mut env, 3), 0xB);
    // x = 9 ^ 2 ^ 0xB = 0 → 桁キャリ列は 0。V ← 0 ^ r2{31}(=0) = 0。
    assert_eq!(cb(&mut env), 0);
    assert_eq!(psw_v(&mut env), 0);
}

#[test]
fn exec_ds_subtract_path_updates_v_and_cb() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // まず V=1 を作る: cb8=0（初期 cb=0）、r2 の語符号ビットが 1。
    // partial = (0<<1)|0 = 0、V=0 → dest = 0 + 0x8000_0000。
    set_gpr(&mut env, 4, 0);
    set_gpr(&mut env, 5, 0x8000_0000);
    step(&mut env, 0x08a4_0443); // ds r5,r4,r3
    assert_eq!(gpr(&mut env, 3), 0x8000_0000);
    assert_eq!(cb(&mut env), 0);
    assert_ne!(psw_v(&mut env), 0); // V ← cb8_new(0) ^ r2{31}(1)
    // 次の ds は V=1 → 減算側。r1=0x20、cb8=0 → partial = 0x40。
    set_gpr(&mut env, 4, 0x20);
    step(&mut env, 0x08a4_0443); // ds r5,r4,r3
    // dest = 0x40 + ~0x8000_0000 + 1 = 0x40 - 0x8000_0000。
    assert_eq!(gpr(&mut env, 3), 0xffff_ffff_8000_0040u64);
    // x = 0x40 ^ ~0x8000_0000 ^ dest = 0xffff_ffff（語）→ 語の
    // 下位 7 桁にキャリ（bit0,4,...,24）。語の出口キャリは 0。
    assert_eq!(cb(&mut env), 0x0111_1111);
    // V ← cb8_new(0) ^ r2{31}(1) = 1（減算側が継続）。
    assert_ne!(psw_v(&mut env), 0);
}

#[test]
fn exec_ds_cond_nullifies_next() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // ds,od（c=7,f=0 → cf=0xE）。V=0 の加算側: 結果が奇数なら
    // 次命令を無効化。partial = (5<<1)|0 = 0xA、dest = 0xA+3 = 0xD。
    set_gpr(&mut env, 5, 5);
    set_gpr(&mut env, 3, 3);
    step(&mut env, 0x0865_e443); // ds,od r3,r5,r3
    assert_eq!(gpr(&mut env, 3), 0xD);
    // PSW.N → 次の ldo は無効化される。
    step(&mut env, 0x3404_0040); // ldo 0x20(r0),r4
    assert_eq!(gpr(&mut env, 4), 0);
    // ds,tr（c=0,f=1 → cf=1）は常に次命令を無効化する。
    step(&mut env, 0x0865_1443); // ds,tr r3,r5,r3
    step(&mut env, 0x3404_0040); // ldo 0x20(r0),r4 → 無効化
    assert_eq!(gpr(&mut env, 4), 0);
}

#[test]
fn exec_dcor_bcd_chain() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // SPEC-PARISC-20 §7-36 Programming Note の BCD 加算手順:
    // 1234 + 5678 + 1000 = 7912（BCD）。nines = 0x9999...。
    set_gpr(&mut env, 4, 0x9999_9999_9999_9999); // nines
    set_gpr(&mut env, 5, 0x1234); // ra
    set_gpr(&mut env, 6, 0x5678); // rb
    set_gpr(&mut env, 7, 0x1000); // rc
    // uaddcm r4,r5,r8 → r8 = ra + ~nines = 0x1234 + 0x6666..6。
    step(&mut env, 0x0885_0988);
    assert_eq!(gpr(&mut env, 8), 0x6666_6666_6666_789A);
    // add r6,r8,r8 → r8 += rb。桁 0: A+8=0x12、桁 1: 9+7+1=0x11
    // → C/B は桁 0・1 に立つ（cb = 0x11）。
    step(&mut env, 0x08c8_0608);
    assert_eq!(gpr(&mut env, 8), 0x6666_6666_6666_CF12);
    assert_eq!(cb(&mut env), 0x11);
    // dcor,i r8,r8 → 桁 0・1 に +6（バイアスを保つ訂正）。
    step(&mut env, 0x0900_0bc8);
    assert_eq!(gpr(&mut env, 8), 0x6666_6666_6666_CF78);
    // add r7,r8,r8 → r8 += rc = 0x1000。桁キャリなし → cb = 0。
    step(&mut env, 0x08e8_0608);
    assert_eq!(gpr(&mut env, 8), 0x6666_6666_6666_DF78);
    assert_eq!(cb(&mut env), 0);
    // dcor r8,r8 → C/B=0 の全桁に -6 → 最終 BCD 0x7912。
    step(&mut env, 0x0900_0b88);
    assert_eq!(gpr(&mut env, 8), 0x7912);
}

#[test]
fn exec_dcor_cond_nullifies_next() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // cb = 0x0001_0001（桁 0 と 4 のキャリ）を add で作る:
    // 0x000F_000F + 0x0001_0001（桁 0: F+1、桁 4: F+1）。
    set_gpr(&mut env, 4, 0x000f_000f);
    set_gpr(&mut env, 5, 0x0001_0001);
    step(&mut env, 0x0885_0606); // add r4,r5,r6
    assert_eq!(cb(&mut env), 0x0001_0001);
    // dcor,nbz r8,r9（c=2,f=1 → cf=5）。C/B=0 の桁は -6、
    // C/B=1 の桁 0・4 はそのまま → res = r8 - 0x6666..6660_6660。
    // 語の全バイトが非零 → NBZ 成立 → 次命令を無効化。
    set_gpr(&mut env, 8, 0x1111_1111_1111_1111);
    step(&mut env, 0x0900_5b89);
    assert_eq!(gpr(&mut env, 9), 0xaaaa_aaaa_aab0_aab1u64);
    step(&mut env, 0x340a_0040); // ldo 0x20(r0),r10 → 無効化
    assert_eq!(gpr(&mut env, 10), 0);
    // dcor,i は +6 側: 桁 0・4 にのみ 0x6。
    set_gpr(&mut env, 8, 0x1111_1111_1111_1111);
    step(&mut env, 0x0900_0bc8); // dcor,i r8,r8
    assert_eq!(gpr(&mut env, 8), 0x1111_1111_1117_1117u64);
}

#[test]
fn exec_addc_subb_consume_cb() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    // 語の出口キャリ C/B{8} だけを add で立てる:
    // 0xFFFF_FFFF + 1 は bit32 へのキャリを生じるが 64 ビットの
    // キャリアウト（C/B{0}＝bit60）は立たない。
    set_gpr(&mut env, 4, 0xffff_ffff);
    set_gpr(&mut env, 5, 1);
    step(&mut env, 0x0885_0606); // add r4,r5,r6
    assert_eq!(cb(&mut env), 0x1111_1111);
    set_gpr(&mut env, 7, 5);
    set_gpr(&mut env, 8, 3);
    // add,c r7,r8,r9: cin = C/B{8} = 1 → 5+3+1 = 9。
    step(&mut env, 0x0907_0709);
    assert_eq!(gpr(&mut env, 9), 9);
    // sub,b r7,r8,r9: cin = 1 → borrow なしで 5-3-0 = 2。
    set_cb(&mut env, 1 << 28);
    step(&mut env, 0x0907_0509);
    assert_eq!(gpr(&mut env, 9), 2);
    // cin = 0 なら borrow が入る: 5-3-1 = 1。
    set_cb(&mut env, 0);
    step(&mut env, 0x0907_0509);
    assert_eq!(gpr(&mut env, 9), 1);
    // add,c も cin = 0 → 5+3+0 = 8。
    set_cb(&mut env, 0);
    step(&mut env, 0x0907_0709);
    assert_eq!(gpr(&mut env, 9), 8);
    // ,d 形は C/B{0}（bit60）を消費する。dw の出口キャリだけを
    // add で立てる: 0xFFFF_FFFF_0000_0000 どうしの和は 64 ビットの
    // キャリアウトを生じるが語の出口キャリ（bit32）は 0。
    set_gpr(&mut env, 4, 0xffff_ffff_0000_0000);
    set_gpr(&mut env, 5, 0xffff_ffff_0000_0000);
    step(&mut env, 0x0885_0606); // add r4,r5,r6
    assert_eq!(cb(&mut env), 0x1111_1111_0000_0000);
    // add,c,d → cin = C/B{0} = 1 で 5+3+1 = 9（語形なら 8）。
    step(&mut env, 0x0907_0729);
    assert_eq!(gpr(&mut env, 9), 9);
    // sub,b,d → borrow なしで 5-3-0 = 2。
    set_cb(&mut env, 1 << 60);
    step(&mut env, 0x0907_0529);
    assert_eq!(gpr(&mut env, 9), 2);
    // cin = 0 → 5-3-1 = 1。
    set_cb(&mut env, 0);
    step(&mut env, 0x0907_0529);
    assert_eq!(gpr(&mut env, 9), 1);
}
