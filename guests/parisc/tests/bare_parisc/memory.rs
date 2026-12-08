// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC のメモリロード／ストア・バイト境界・ベース修飾命令の実行テストである。

use crate::harness::{env, fpr, gpr, mem_bytes, set_fpr, set_gpr, set_q, step};
use polyisa_mem::{Perms, VirtAddr};

#[test]
fn exec_stby_begin_end_bytes() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // stby,b r2,0(r6): a=0、m=0。EA&3=1 → ワードの bytes 1..3 に
    // r2 の BE バイト 1..3 を書く。
    set_gpr(&mut env, 6, 0x2001);
    set_gpr(&mut env, 2, 0xaabb_ccdd);
    step(&mut env, 0x0cc2_1300);
    assert_eq!(mem_bytes(&mut env, 0x2000, 4), [0x00, 0xbb, 0xcc, 0xdd]);
    // stby,e r2,0(r6): a=1。ワード先頭から EA 直前まで → byte0 だけ。
    env.backend
        .mem
        .write(VirtAddr(0x2000), &[0, 0, 0, 0])
        .unwrap();
    step(&mut env, 0x0cc2_3300);
    assert_eq!(mem_bytes(&mut env, 0x2000, 4), [0xaa, 0, 0, 0]);
    // stby,b,m r2,4(r6): EA=更新前の r6、書き戻しは (r6+4)&~3。
    set_gpr(&mut env, 6, 0x2001);
    set_gpr(&mut env, 2, 0xaabb_ccdd);
    step(&mut env, 0x0cc2_1328);
    assert_eq!(gpr(&mut env, 6), 0x2004);
}

#[test]
fn exec_stdby_begin() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // stdby,b r2,0(r6): EA&7=1 → ダブルワードの bytes 1..7。
    set_gpr(&mut env, 6, 0x2001);
    set_gpr(&mut env, 2, 0x1122_3344_5566_7788);
    step(&mut env, 0x0cc2_1340);
    assert_eq!(
        mem_bytes(&mut env, 0x2000, 8),
        [0x00, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
    );
}

#[test]
fn exec_fp_load_store_moves_bits() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // fstd fr5,0(r6): 64 ビットをそのまま格納（busybox の memcpy
    // で実際に停止した語 0x2c30122c と同形式）。
    set_gpr(&mut env, 6, 0x2000);
    set_fpr(&mut env, 5, 0x1122_3344_5566_7788);
    step(&mut env, 0x2cc0_1205);
    assert_eq!(
        mem_bytes(&mut env, 0x2000, 8),
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
    );
    // fldd fr7,0(r6): 同じ内容を別レジスタへ読み戻す。
    step(&mut env, 0x2cc0_1007);
    assert_eq!(fpr(&mut env, 7), 0x1122_3344_5566_7788);
    // fstw fr4R,0(r6): opcode 0x09。右半分（下位 32 ビット）だけ
    // を書く（r64t = cat(bit6=1,t5=4) = 36 → 4R）。
    set_fpr(&mut env, 4, 0xaabb_ccdd_1122_3344);
    step(&mut env, 0x24c0_1244);
    assert_eq!(mem_bytes(&mut env, 0x2000, 4), [0x11, 0x22, 0x33, 0x44]);
    // fstw fr4L: 左半分（上位 32 ビット）。r64t=4。
    step(&mut env, 0x24c0_1204);
    assert_eq!(mem_bytes(&mut env, 0x2000, 4), [0xaa, 0xbb, 0xcc, 0xdd]);
    // fldw fr8R: メモリ 4 バイトを右半分に読む（左半分は保持）。
    set_fpr(&mut env, 8, 0xdead_beef_cafe_f00d);
    step(&mut env, 0x24c0_1048);
    assert_eq!(fpr(&mut env, 8), 0xdead_beef_aabb_ccdd);
    // flddx インデックス形式: EA = r6 + r7。
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0xfeed_face_0bad_c0deu64.to_be_bytes())
        .unwrap();
    set_gpr(&mut env, 7, 0x8);
    step(&mut env, 0x2cc7_0009);
    assert_eq!(fpr(&mut env, 9), 0xfeed_face_0bad_c0de);
}

// ---- 絶対番地ロード/ストア・probe・break・diag（段階17・PR6）----
// ldaw/ldda/ldawx/lddax/stda は絶対番地かつ特権命令だが、本モデルは
// 特権遷移を持たないので Level 0 記述どおり通常ロード/ストアに
// 畳む。probe も access-right メタデータのない
// フラットメモリ近似（マップ済み＋要求許可なら 1）で検査する。
// Ref: SPEC-PARISC-11 §5-45/§5-39/§5-51/§5-154..§5-157,
// SPEC-PARISC-20 §7-78/§7-87/§7-138/§7-113/§7-114.

#[test]
fn exec_ldaw_ldda_short_forms() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xdead_beefu32.to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0x1122_3344_5566_7788u64.to_be_bytes())
        .unwrap();
    // ldaw r9,0(r6): 32 ビットの絶対ロード（通常 ldw と同じ動作）。
    set_gpr(&mut env, 6, 0x2000);
    step(&mut env, 0x0cc0_1189);
    assert_eq!(gpr(&mut env, 9), 0xdead_beef);
    assert_eq!(gpr(&mut env, 6), 0x2000); // 修飾なしなので基底不変。
    // ldaw,ma r9,4(r6): EA = 旧基底 0x2000、書戻し r6 = 0x2004。
    step(&mut env, 0x0cc8_11a9);
    assert_eq!(gpr(&mut env, 9), 0xdead_beef);
    assert_eq!(gpr(&mut env, 6), 0x2004);
    // ldaw,mb r9,-4(r6): 先に r6 = 0x2000 に更新してから読む。
    // im5 フィールドは (値<<1)|符号の配置で -4 は 25（0b11001）。
    step(&mut env, 0x0cd9_31a9);
    assert_eq!(gpr(&mut env, 9), 0xdead_beef);
    assert_eq!(gpr(&mut env, 6), 0x2000);
    // ldda r9,8(r6): 64 ビット形（PA 2.0）。im5=+8 はフィールド 16。
    step(&mut env, 0x0cd0_1109);
    assert_eq!(gpr(&mut env, 9), 0x1122_3344_5566_7788);
}

#[test]
fn exec_ldawx_lddax_indexed_forms() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xcafe_babeu32.to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2008), &0xfeed_0000_1111_2222u64.to_be_bytes())
        .unwrap();
    set_gpr(&mut env, 6, 0x2000);
    set_gpr(&mut env, 7, 8);
    // ldawx r7(r6),r9: u=0,m=0 → EA = r6 + r7 = 0x2008 の語。
    step(&mut env, 0x0cc7_0189);
    assert_eq!(gpr(&mut env, 9), 0xfeed_0000);
    // ldawx,s r7(r6),r9: u=1 → x<<2 で EA = 0x2000 + 32（語は
    // 0x2020 に無いので 0。先に書いておく）。
    env.backend
        .mem
        .write(VirtAddr(0x2020), &0x0000_4242u32.to_be_bytes())
        .unwrap();
    step(&mut env, 0x0cc7_2189);
    assert_eq!(gpr(&mut env, 9), 0x4242);
    assert_eq!(gpr(&mut env, 6), 0x2000); // m=0 なので基底不変。
    // ldawx,m r7(r6),r9: m=1 → EA = r6（0x2000）の語を読み、
    // 書戻し r6 += r7。
    step(&mut env, 0x0cc7_01a9);
    assert_eq!(gpr(&mut env, 9), 0xcafe_babe);
    assert_eq!(gpr(&mut env, 6), 0x2008);
    // lddax r7(r6),r9: 64 ビット index 形。EA = 0x2008+8 = 0x2010。
    env.backend
        .mem
        .write(VirtAddr(0x2010), &0xa5a5_5a5a_1234_5678u64.to_be_bytes())
        .unwrap();
    step(&mut env, 0x0cc7_0109);
    assert_eq!(gpr(&mut env, 9), 0xa5a5_5a5a_1234_5678);
    // lddax,s r1(r6),r9: u=1 → x<<3。r1=1 で EA = 0x2008+8 = 0x2010。
    set_gpr(&mut env, 1, 1);
    step(&mut env, 0x0cc1_2109);
    assert_eq!(gpr(&mut env, 9), 0xa5a5_5a5a_1234_5678);
}

#[test]
fn exec_staw_stda_short_forms() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    set_gpr(&mut env, 6, 0x2000);
    set_gpr(&mut env, 7, 0x1122_3344_5566_7788);
    // staw r7,0(r6): 32 ビットの絶対ストア（下位 32 ビットを書く）。
    step(&mut env, 0x0cc7_1380);
    assert_eq!(mem_bytes(&mut env, 0x2000, 4), [0x55, 0x66, 0x77, 0x88]);
    // stda r7,0(r6): 64 ビット形（PA 2.0）。
    step(&mut env, 0x0cc7_13c0);
    assert_eq!(
        mem_bytes(&mut env, 0x2000, 8),
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
    );
    // stda,ma r7,8(r6): EA = 旧基底、書戻し r6 += 8。
    step(&mut env, 0x0cc7_13f0);
    assert_eq!(gpr(&mut env, 6), 0x2008);
    assert_eq!(
        mem_bytes(&mut env, 0x2000, 8),
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
    );
}

// ---- 基底更新ロードで b == t の書き込み順（段階17・PR6 レビュー #1）----
// spec の Operation は基底更新（`GR[b] ← GR[b] + dx`）を先に行い
// `GR[t] ← mem_load(...)` を後に書くので、`,ma`/`,mb`/`,m`/`,sm` 完語
// で b == t のときロード値が書き戻し値に勝つ。
// Ref: SPEC-PARISC-11 §5-34/§5-42/§5-36/§5-39/§5-45/§5-40/§5-46
// （"If base register modification is specified and b = t, the value
// loaded is the …"）、SPEC-PARISC-20 §7-78/§7-87.

#[test]
fn exec_load_modify_base_eq_target_keeps_loaded() {
    let mut env = env();
    set_q(&mut env, 0x1000);
    env.backend.mem.map(VirtAddr(0x1000), 2, Perms::RW).unwrap();
    // 0x1ff8 の qword 書込みの後で 0x1ffc の word 書込みが下位
    // 4 バイトを上書きするので、0x1ff8 の 64 ビットは
    // 0x9999_8888_aaaa_0001 になる。
    env.backend
        .mem
        .write(VirtAddr(0x1ff8), &0x9999_8888_7777_6666u64.to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x1ffc), &0xaaaa_0001u32.to_be_bytes())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0x1212_3434_5656_7878u64.to_be_bytes())
        .unwrap();
    set_gpr(&mut env, 7, 8);

    // オフセット形式（load_off 経路）: ldwm は常に基底更新。
    // ldwm -4(r9),r9（disp<0 → 事前更新、EA = 0x1ffc）。
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x4d29_3ff9);
    assert_eq!(gpr(&mut env, 9), 0xaaaa_0001); // 0x1ffc ではない
    // Format 3 の ldd,mb r9,-8(r9)（EA = 0x1ff8 の 64 ビット。
    // 実メモリ値は上書き後の 0x9999_8888_aaaa_0001）。
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x5129_3ffd);
    assert_eq!(gpr(&mut env, 9), 0x9999_8888_aaaa_0001);

    // im5 形式: ldw,ma r9,4(r9)（事後、EA = 旧 r9 = 0x2000）。
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d28_10a9);
    assert_eq!(gpr(&mut env, 9), 0x1212_3434); // 0x2004 ではない
    // ldw,mb r9,-4(r9)（事前、EA = 0x1ffc）。
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d39_30a9);
    assert_eq!(gpr(&mut env, 9), 0xaaaa_0001);

    // index 形式: ldbx,m r7(r9),r9（EA = r9、書戻しは r9+r7）。
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d27_0029);
    assert_eq!(gpr(&mut env, 9), 0x12); // 先頭バイト
    // ldwx,m r7(r9),r9（u=0,m=1 → ,m 完語）。
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d27_00a9);
    assert_eq!(gpr(&mut env, 9), 0x1212_3434); // 0x2008 ではない

    // 不可分ロード: ldcw,mb r9,-4(r9)（事前、EA = 0x1ffc、
    // ロードと 0 クリアは不可分）。
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d39_31e9);
    assert_eq!(gpr(&mut env, 9), 0xaaaa_0001);
    assert_eq!(mem_bytes(&mut env, 0x1ffc, 4), [0, 0, 0, 0]);
    // ldcd,ma r9,8(r9)（事後、EA = 0x2000 の 64 ビット）。
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d30_1169);
    assert_eq!(gpr(&mut env, 9), 0x1212_3434_5656_7878);
    // ldcwx,m r7(r9),r9 / ldcdx,m r7(r9),r9（index 形の ,m）。
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xabcd_0000_1111_2222u64.to_be_bytes())
        .unwrap();
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d27_01e9);
    assert_eq!(gpr(&mut env, 9), 0xabcd_0000);
    // ldcwx が 0x2000-0x2003 を 0 クリアしたので、ldcdx が読む
    // 64 ビットは上位 32 ビットが 0。
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d27_0169);
    assert_eq!(gpr(&mut env, 9), 0x0000_0000_1111_2222);
    assert_eq!(mem_bytes(&mut env, 0x2000, 8), [0; 8]);

    // 絶対番地形: ldaw,ma r9,4(r9) / ldda,ma r9,8(r9)。
    env.backend
        .mem
        .write(VirtAddr(0x2000), &0xabcd_0000_1111_2222u64.to_be_bytes())
        .unwrap();
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d28_11a9);
    assert_eq!(gpr(&mut env, 9), 0xabcd_0000);
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d30_1129);
    assert_eq!(gpr(&mut env, 9), 0xabcd_0000_1111_2222);
    // ldawx,m r7(r9),r9 / lddax,sm r7(r9),r9（,m / ,sm 完語）。
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d27_01a9);
    assert_eq!(gpr(&mut env, 9), 0xabcd_0000);
    set_gpr(&mut env, 9, 0x2000);
    step(&mut env, 0x0d27_2129);
    assert_eq!(gpr(&mut env, 9), 0xabcd_0000_1111_2222);
}
