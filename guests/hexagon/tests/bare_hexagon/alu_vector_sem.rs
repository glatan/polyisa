// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon ALU・述語・ペア・シフト・ビット・飽和・ベクトル意味論のテストである（HX5）。

use super::harness::{BASE, exec1, run_env};
use polyisa_guest_hexagon::*;
use polyisa_sem::Backend as _;

// ---- HX5: 実行意味論 ----

#[test]
fn hx5_alu32() {
    let mut env = run_env();
    sem::r_set(&mut env.backend, 4, 0x7fff_ffff);
    sem::r_set(&mut env.backend, 5, 2);
    // r3 = add(r4,r5):sat — 飽和 + USR.OVF。
    exec1(&mut env, 0xf644c503);
    assert_eq!(sem::r_get(&env.backend, 3), 0x7fff_ffff);
    assert_eq!(env.backend.get(sem::usr_ref()) & 1, 1);
    // r3 = sub(r4,r5) — 第 1 被演算子 - 第 2 被演算子。
    exec1(&mut env, 0xf325c403);
    assert_eq!(sem::r_get(&env.backend, 3), 0x7fff_fffd);
    // r3 = and(r5,~r4) — 2 & ~0x7fffffff = 0。
    exec1(&mut env, 0xf184c503);
    assert_eq!(sem::r_get(&env.backend, 3), 0);
    sem::r_set(&mut env.backend, 4, 0xffff_fffd);
    exec1(&mut env, 0xf184c503);
    assert_eq!(sem::r_get(&env.backend, 3), 2);
    // r3 = or(r5,~r4) — 2 | ~0xffff_fffd = 2。
    exec1(&mut env, 0xf1a4c503);
    assert_eq!(sem::r_get(&env.backend, 3), 2);
    // r3 = xor(r4,r5) — 0xffff_fffd ^ 2。
    exec1(&mut env, 0xf164c503);
    assert_eq!(sem::r_get(&env.backend, 3), 0xffff_ffff);
    // r3 = sub(#0x12,r4) — 0x12 - 0xffff_fffd = 0x15。
    exec1(&mut env, 0x7644c243);
    assert_eq!(sem::r_get(&env.backend, 3), 0x15);
    // r3 = sub(r4,r5):sat — 0x80000000 - 2 のアンダーフロー。
    sem::r_set(&mut env.backend, 4, 0x8000_0000);
    exec1(&mut env, 0xf6c5c403);
    assert_eq!(sem::r_get(&env.backend, 3), 0x8000_0000);
}

#[test]
fn hx5_combine_mux() {
    let mut env = run_env();
    sem::r_set(&mut env.backend, 4, 0x1111_2222);
    sem::r_set(&mut env.backend, 5, 0x3333_4444);
    // r5:4 = combine(r4,r5) — 下位=第 2 オペランド、上位=第 1。
    exec1(&mut env, 0xf504c504);
    assert_eq!(sem::r_get(&env.backend, 4), 0x3333_4444);
    assert_eq!(sem::r_get(&env.backend, 5), 0x1111_2222);
    // r3 = combine(r4.h,r5.l) — 直前の combine で確定した
    // r4=0x33334444, r5=0x11112222 を読む。(t.h<<16)|s.l。
    exec1(&mut env, 0xf3a5c403);
    assert_eq!(sem::r_get(&env.backend, 3), 0x3333_2222);
    // r5:4 = combine(#0x12,#0x34)。
    exec1(&mut env, 0x7c1ac244);
    assert_eq!(sem::r_get(&env.backend, 4), 0x34);
    assert_eq!(sem::r_get(&env.backend, 5), 0x12);
    // r5:4 = packhl(r4,r5) — w0=(t.l,s.l)、w1=(t.h,s.h)。
    sem::r_set(&mut env.backend, 4, 0xaaaa_1111);
    sem::r_set(&mut env.backend, 5, 0xbbbb_2222);
    exec1(&mut env, 0xf584c504);
    assert_eq!(sem::r_get(&env.backend, 4), 0x1111_2222);
    assert_eq!(sem::r_get(&env.backend, 5), 0xaaaa_bbbb);
    // mux: p0=0 → 第 3 オペランド、p0=1 → 第 2。
    sem::p_set(&mut env.backend, 0, 0);
    exec1(&mut env, 0xf404c503); // r3 = mux(p0,r4,r5)
    assert_eq!(sem::r_get(&env.backend, 3), 0xaaaa_bbbb);
    sem::p_set(&mut env.backend, 0, 0xff);
    exec1(&mut env, 0xf404c503);
    assert_eq!(sem::r_get(&env.backend, 3), 0x1111_2222);
    // r3 = mux(p0,#0x12,#0x34)。
    exec1(&mut env, 0x7a1ac243);
    assert_eq!(sem::r_get(&env.backend, 3), 0x12);
}

#[test]
fn hx5_predicates() {
    let mut env = run_env();
    sem::r_set(&mut env.backend, 4, 5);
    sem::r_set(&mut env.backend, 5, 7);
    exec1(&mut env, 0xf204c500); // p0 = cmp.eq(r4,r5)
    assert_eq!(sem::p_get(&env.backend, 0), 0);
    exec1(&mut env, 0xf244c500); // p0 = cmp.gt(r4,r5)
    assert_eq!(sem::p_get(&env.backend, 0), 0);
    exec1(&mut env, 0xf264c500); // p0 = cmp.gtu(r4,r5)
    assert_eq!(sem::p_get(&env.backend, 0), 0);
    exec1(&mut env, 0xf244c510); // p0 = !cmp.gt(r4,r5)
    assert_eq!(sem::p_get(&env.backend, 0), 0xff);
    sem::r_set(&mut env.backend, 4, 0xffff_ffff);
    exec1(&mut env, 0xf264c500); // gtu: 0xffffffff > 7
    assert_eq!(sem::p_get(&env.backend, 0), 0xff);
    exec1(&mut env, 0xf244c500); // gt: -1 > 7 → false
    assert_eq!(sem::p_get(&env.backend, 0), 0);
    // 即値比較。p0 = cmp.gtu(r4,#0x12) — u9 として解釈。
    exec1(&mut env, 0x7584c240);
    assert_eq!(sem::p_get(&env.backend, 0), 0xff);
    // r3 = p0（zxt）、p0 = r3。
    exec1(&mut env, 0x8940c003);
    assert_eq!(sem::r_get(&env.backend, 3), 0xff);
    sem::r_set(&mut env.backend, 3, 0xaa);
    exec1(&mut env, 0x8543c000); // p0 = r3
    assert_eq!(sem::p_get(&env.backend, 0), 0xaa);
    // p 演算。p0 = and(p1,or(p2,!p3))。
    sem::p_set(&mut env.backend, 1, 0xff);
    sem::p_set(&mut env.backend, 2, 0);
    sem::p_set(&mut env.backend, 3, 0xff);
    exec1(&mut env, 0x6bb1c2c0); // and(p1,or(p2,!p3))
    assert_eq!(sem::p_get(&env.backend, 0), 0);
    sem::p_set(&mut env.backend, 3, 0);
    exec1(&mut env, 0x6bb1c2c0);
    assert_eq!(sem::p_get(&env.backend, 0), 0xff);
    // fastcorner9: 9 連続ビット。p1=0xff,p2=0xff → 連続 16 ビット → 真。
    sem::p_set(&mut env.backend, 1, 0xff);
    sem::p_set(&mut env.backend, 2, 0xff);
    exec1(&mut env, 0x6b01e290);
    assert_eq!(sem::p_get(&env.backend, 0), 0xff);
    // (0xff<<8)|0x7f = 0xff7f → 複製で 16 連続 → 真。
    sem::p_set(&mut env.backend, 2, 0x7f);
    exec1(&mut env, 0x6b01e290);
    assert_eq!(sem::p_get(&env.backend, 0), 0xff);
    // (0x3f<<8)|0x7f = 0x3f7f → 最長 7 連続 → 偽。
    sem::p_set(&mut env.backend, 1, 0x3f);
    exec1(&mut env, 0x6b01e290);
    assert_eq!(sem::p_get(&env.backend, 0), 0);
    // cmpb/cmph。p0 = cmpb.eq(r4,r5)。
    sem::r_set(&mut env.backend, 4, 0x12);
    sem::r_set(&mut env.backend, 5, 0x112);
    exec1(&mut env, 0xc7c4c5c0);
    assert_eq!(sem::p_get(&env.backend, 0), 0xff);
    exec1(&mut env, 0xc7c4c560); // cmph.eq
    assert_eq!(sem::p_get(&env.backend, 0), 0);
}

#[test]
fn hx5_pair_ops() {
    let mut env = run_env();
    sem::r_set(&mut env.backend, 4, 0xffff_ffff);
    sem::r_set(&mut env.backend, 5, 0x7fff_ffff);
    sem::r_set(&mut env.backend, 6, 1);
    sem::r_set(&mut env.backend, 7, 0);
    // r5:4 = add(r5:4,r7:6):sat — 0x7fff..ff + 1 で飽和。
    exec1(&mut env, 0xd364c6a4);
    assert_eq!(sem::r_get(&env.backend, 4), 0xffff_ffff);
    assert_eq!(sem::r_get(&env.backend, 5), 0x7fff_ffff);
    // r5:4 = sub(r5:4,r7:6) — 第 1 ペア - 第 2 ペア。
    exec1(&mut env, 0xd326c4e4);
    assert_eq!(sem::r_get(&env.backend, 4), 0xffff_fffe);
    assert_eq!(sem::r_get(&env.backend, 5), 0x7fff_ffff);
    // p0 = cmp.gtu(r5:4,r7:6) — 0x7fff..fe > 1 → 真。
    exec1(&mut env, 0xd284c680);
    assert_eq!(sem::p_get(&env.backend, 0), 0xff);
    // r5:4 = max(r5:4,r7:6) — 符号。
    exec1(&mut env, 0xd3c4c684);
    assert_eq!(
        (sem::r_get(&env.backend, 4), sem::r_get(&env.backend, 5)),
        (0xffff_fffe, 0x7fff_ffff)
    );
    // carry: p0=0xff（繰上り 1）。
    sem::p_set(&mut env.backend, 0, 0xff);
    sem::r_set(&mut env.backend, 4, 0xffff_ffff);
    sem::r_set(&mut env.backend, 5, 0xffff_ffff);
    sem::r_set(&mut env.backend, 6, 1);
    sem::r_set(&mut env.backend, 7, 0);
    exec1(&mut env, 0xc2c4c604); // r5:4 = add(r5:4,r7:6,p0):carry
    assert_eq!(sem::r_get(&env.backend, 4), 1);
    assert_eq!(sem::r_get(&env.backend, 5), 0);
    assert_eq!(sem::p_get(&env.backend, 0), 0xff); // キャリーアウト。
}

#[test]
fn hx5_shifts() {
    let mut env = run_env();
    sem::r_set(&mut env.backend, 4, 0x8000_0001);
    sem::r_set(&mut env.backend, 5, 5);
    // r3 = asr(r4,#5)。
    exec1(&mut env, 0x8c04c503);
    assert_eq!(sem::r_get(&env.backend, 3), 0xfc00_0000);
    // r3 = lsr(r4,#5)。
    exec1(&mut env, 0x8c04c523);
    assert_eq!(sem::r_get(&env.backend, 3), 0x0400_0000);
    // r3 = rol(r4,#5)。
    exec1(&mut env, 0x8c04c563);
    assert_eq!(sem::r_get(&env.backend, 3), 0x0000_0030);
    // r3 = asr(r4,r5): r5=5 → 算術右 5。
    exec1(&mut env, 0xc644c503);
    assert_eq!(sem::r_get(&env.backend, 3), 0xfc00_0000);
    // 負シフト量: r5 = -3 → 左 3。
    sem::r_set(&mut env.backend, 5, 0xffff_fffd);
    exec1(&mut env, 0xc644c583); // r3 = asl(r4,r5) — 負量は算術右
    assert_eq!(sem::r_get(&env.backend, 3), 0xf000_0000);
    // asl:sat — 0x40000000 asl 1 → 飽和。
    sem::r_set(&mut env.backend, 4, 0x4000_0000);
    sem::r_set(&mut env.backend, 5, 1);
    exec1(&mut env, 0xc604c583);
    assert_eq!(sem::r_get(&env.backend, 3), 0x7fff_ffff);
    // 64 ビット。r5:4 = lsl(r5:4,r5) — r5=5 がシフト量。
    sem::r_set(&mut env.backend, 4, 1);
    sem::r_set(&mut env.backend, 5, 5);
    exec1(&mut env, 0xc384c5c4);
    assert_eq!(
        (sem::r_get(&env.backend, 4), sem::r_get(&env.backend, 5)),
        (0x0000_0020, 0x0000_00a0)
    );
    // r3 = lsl(#-2,r5) — zxt した 0xfffffffe を論理シフト。
    sem::r_set(&mut env.backend, 5, 4);
    exec1(&mut env, 0xc69fc5c3);
    assert_eq!(sem::r_get(&env.backend, 3), 0xffff_ffe0);
    // r3 = addasl(r4,r5,#3) = r4 + r5<<3。
    sem::r_set(&mut env.backend, 4, 10);
    sem::r_set(&mut env.backend, 5, 2);
    exec1(&mut env, 0xc405c463);
    assert_eq!(sem::r_get(&env.backend, 3), 26);
    // r3 += asr(r4,#5) — 破壊的累積は同じ語の古い r3 を読む。
    sem::r_set(&mut env.backend, 3, 100);
    sem::r_set(&mut env.backend, 4, 0x8000_0000);
    exec1(&mut env, 0x8e04c583);
    assert_eq!(
        sem::r_get(&env.backend, 3),
        100u32.wrapping_add(0xfc00_0000)
    );
}

#[test]
fn hx5_bits() {
    let mut env = run_env();
    sem::r_set(&mut env.backend, 4, 0x00f0_f000);
    exec1(&mut env, 0x8c04c0a3); // cl0
    assert_eq!(sem::r_get(&env.backend, 3), 8);
    exec1(&mut env, 0x8c04c0c3); // cl1（先頭 1 の個数=0）
    assert_eq!(sem::r_get(&env.backend, 3), 0);
    sem::r_set(&mut env.backend, 4, 0xffff_f0f0);
    exec1(&mut env, 0x8c04c0c3); // cl1（先頭 1 の個数=16+4=20）
    assert_eq!(sem::r_get(&env.backend, 3), 20);
    exec1(&mut env, 0x8c04c083); // clb = 先頭符号ビット列=20
    assert_eq!(sem::r_get(&env.backend, 3), 20);
    exec1(&mut env, 0x8c44c083); // ct0（末尾 0 の個数=4）
    assert_eq!(sem::r_get(&env.backend, 3), 4);
    sem::r_set(&mut env.backend, 4, 0x0000_ffff);
    exec1(&mut env, 0x8c44c0a3); // ct1（末尾 1 の個数=16）
    assert_eq!(sem::r_get(&env.backend, 3), 16);
    exec1(&mut env, 0x8c04c0e3); // normamt = 16-1=15
    assert_eq!(sem::r_get(&env.backend, 3), 15);
    sem::r_set(&mut env.backend, 4, 0xaaa5_555a);
    sem::r_set(&mut env.backend, 5, 0xffff_00ff);
    exec1(&mut env, 0xd5e4c503); // parity = popcount(r4&r5)&1
    let want = (0xaaa5_555au32 & 0xffff_00ff).count_ones() & 1;
    assert_eq!(sem::r_get(&env.backend, 3), want);
    exec1(&mut env, 0x8c44c0c3); // brev
    assert_eq!(sem::r_get(&env.backend, 3), 0xaaa5_555au32.reverse_bits());
    exec1(&mut env, 0x8c84c0e3); // swiz
    assert_eq!(sem::r_get(&env.backend, 3), 0x5a55_a5aa);
    // popcount(r5:4)。
    sem::r_set(&mut env.backend, 4, 0xffff_ffff);
    sem::r_set(&mut env.backend, 5, 1);
    exec1(&mut env, 0x8864c063);
    assert_eq!(sem::r_get(&env.backend, 3), 33);
    // tstbit/setbit/clrbit/togglebit。
    sem::r_set(&mut env.backend, 4, 0x8);
    exec1(&mut env, 0x8504c300); // p0 = tstbit(r4,#3)
    assert_eq!(sem::p_get(&env.backend, 0), 0xff);
    exec1(&mut env, 0x8524c300); // !tstbit
    assert_eq!(sem::p_get(&env.backend, 0), 0);
    sem::r_set(&mut env.backend, 4, 0);
    exec1(&mut env, 0x8cc4c303); // r3 = setbit(r4,#3)
    assert_eq!(sem::r_get(&env.backend, 3), 8);
    exec1(&mut env, 0x8cc4c323); // r3 = clrbit(r4,#3)
    assert_eq!(sem::r_get(&env.backend, 3), 0);
    exec1(&mut env, 0x8cc4c343); // r3 = togglebit(r4,#3)
    assert_eq!(sem::r_get(&env.backend, 3), 8);
    // bitsclr/bitsset。
    sem::r_set(&mut env.backend, 4, 0xc);
    sem::r_set(&mut env.backend, 5, 0xf);
    exec1(&mut env, 0xc784c500); // p0 = bitsclr(r4,r5) — r4&r5!=0 → 偽
    assert_eq!(sem::p_get(&env.backend, 0), 0);
    sem::r_set(&mut env.backend, 4, 0x30);
    exec1(&mut env, 0xc784c500); // r4&r5==0 → 真
    assert_eq!(sem::p_get(&env.backend, 0), 0xff);
    exec1(&mut env, 0xc744c500); // bitsset(r4,r5) — r4&r5==r5? 0x30&0xf!=0xf → 偽
    assert_eq!(sem::p_get(&env.backend, 0), 0);
}

#[test]
fn hx5_bitfield() {
    let mut env = run_env();
    // extract: 幅 5、オフセット 10 → 符号拡張。
    sem::r_set(&mut env.backend, 4, 0b0_1111 << 10);
    exec1(&mut env, 0x8da4c543); // r3 = extract(r4,#5,#10)
    assert_eq!(sem::r_get(&env.backend, 3), 0xf);
    sem::r_set(&mut env.backend, 4, 0b1_0000 << 10); // フィールド先頭ビット=1
    exec1(&mut env, 0x8da4c543);
    assert_eq!(sem::r_get(&env.backend, 3), 0xffff_fff0);
    exec1(&mut env, 0x8d24c543); // r3 = extractu(r4,#5,#10)
    assert_eq!(sem::r_get(&env.backend, 3), 0x10);
    // insert: r3 の [14:10] を r4 の下位 5 ビットで置換。
    sem::r_set(&mut env.backend, 3, 0xffff_ffff);
    sem::r_set(&mut env.backend, 4, 0b1_0101);
    exec1(&mut env, 0x8f24c543); // r3 = insert(r4,#5,#10)
    assert_eq!(sem::r_get(&env.backend, 3), 0xffff_d7ff);
    // bitsplit: #7 で分割。
    sem::r_set(&mut env.backend, 4, 0x1234_567f);
    exec1(&mut env, 0x88c4c784);
    assert_eq!(sem::r_get(&env.backend, 4), 0x7f);
    assert_eq!(sem::r_get(&env.backend, 5), 0x1234_567f >> 7);
    // tableidxb(r4,#5,#10):raw — off=10、幅 5 でフィールド抽出。
    sem::r_set(&mut env.backend, 3, 0xdead_beef);
    sem::r_set(&mut env.backend, 4, 0x0000_5430); // off10..14 = 0b10101
    exec1(&mut env, 0x8704caa3);
    let field = (0x5430u32 >> 10) & 0x1f;
    let want = (0xdead_beef & !0x1f) | field;
    assert_eq!(sem::r_get(&env.backend, 3), want);
}

#[test]
fn hx5_sat_round() {
    let mut env = run_env();
    // sat(r5:4): 64→32 飽和。
    sem::r_set(&mut env.backend, 4, 0x0000_0001);
    sem::r_set(&mut env.backend, 5, 0x7fff_ffff);
    exec1(&mut env, 0x88c4c003);
    assert_eq!(sem::r_get(&env.backend, 3), 0x7fff_ffff);
    assert_eq!(env.backend.get(sem::usr_ref()) & 1, 1);
    // sath/satuh/satb/satub。
    sem::r_set(&mut env.backend, 4, 0x0001_2345);
    exec1(&mut env, 0x8cc4c083); // sath
    assert_eq!(sem::r_get(&env.backend, 3), 0x7fff);
    exec1(&mut env, 0x8cc4c0a3); // satuh
    assert_eq!(sem::r_get(&env.backend, 3), 0xffff);
    sem::r_set(&mut env.backend, 4, 0xffff_ff80); // -128
    exec1(&mut env, 0x8cc4c0e3); // satb → -128
    assert_eq!(sem::r_get(&env.backend, 3), 0xffff_ff80);
    exec1(&mut env, 0x8cc4c0c3); // satub → 負→0
    assert_eq!(sem::r_get(&env.backend, 3), 0);
    // round(r5:4):sat — sat64(x+0x080000000) の上位ワード。
    sem::r_set(&mut env.backend, 4, 0xf800_0000);
    sem::r_set(&mut env.backend, 5, 0x7fff_ffff);
    exec1(&mut env, 0x88c4c023);
    assert_eq!(sem::r_get(&env.backend, 3), 0x7fff_ffff);
    // vsathub / vsathb / vsatwh / vsatwuh（64→32 パック）。
    sem::r_set(&mut env.backend, 4, 0x8001_7fff);
    sem::r_set(&mut env.backend, 5, 0x0080_ffff);
    exec1(&mut env, 0x8804c003); // vsathub — usat_8(h[i])→ub[i]
    assert_eq!(sem::r_get(&env.backend, 3), 0x8000_00ff);
    exec1(&mut env, 0x8804c0c3); // vsathb — sat_8(h[i])→b[i]
    assert_eq!(sem::r_get(&env.backend, 3), 0x7fff_807f);
    // vrndwh。
    sem::r_set(&mut env.backend, 4, 0x0000_8000);
    sem::r_set(&mut env.backend, 5, 0x0000_8001);
    exec1(&mut env, 0x8884c083);
    assert_eq!(sem::r_get(&env.backend, 3), 0x0001_0001);
}

#[test]
fn hx5_vector() {
    let mut env = run_env();
    // vtrunehb / vtrunohb: 偶数/奇数バイトを集める。
    sem::r_set(&mut env.backend, 4, 0x3322_1100);
    sem::r_set(&mut env.backend, 5, 0x7766_5544);
    exec1(&mut env, 0x8884c043); // r3 = vtrunehb(r5:4)
    assert_eq!(sem::r_get(&env.backend, 3), 0x6644_2200);
    exec1(&mut env, 0x8884c003); // vtrunohb
    assert_eq!(sem::r_get(&env.backend, 3), 0x7755_3311);
    // vsplatb / vsplath。
    sem::r_set(&mut env.backend, 4, 0x0000_00ab);
    exec1(&mut env, 0x8c44c0e3); // r3 = vsplatb(r4)
    assert_eq!(sem::r_get(&env.backend, 3), 0xabab_abab);
    exec1(&mut env, 0x8444c044); // r5:4 = vsplath(r4)
    assert_eq!(sem::r_get(&env.backend, 4), 0x00ab_00ab);
    assert_eq!(sem::r_get(&env.backend, 5), 0x00ab_00ab);
    // vsxtbh/vzxtbh（バイト→半語、符号/ゼロ拡張）。
    sem::r_set(&mut env.backend, 4, 0x80ff_7f01);
    exec1(&mut env, 0x8404c004); // r5:4 = vsxtbh(r4)
    assert_eq!(sem::r_get(&env.backend, 4), 0x007f_0001);
    assert_eq!(sem::r_get(&env.backend, 5), 0xff80_ffff);
    sem::r_set(&mut env.backend, 4, 0x80ff_7f01);
    exec1(&mut env, 0x8404c044); // r5:4 = vzxtbh(r4)
    assert_eq!(sem::r_get(&env.backend, 4), 0x007f_0001);
    assert_eq!(sem::r_get(&env.backend, 5), 0x0080_00ff);
    // interleave/deinterleave。
    sem::r_set(&mut env.backend, 4, 0xffff_ffff);
    sem::r_set(&mut env.backend, 5, 0);
    exec1(&mut env, 0x80c4c0a4); // r5:4 = interleave(r5:4)
    assert_eq!(sem::r_get(&env.backend, 4), 0x5555_5555);
    assert_eq!(sem::r_get(&env.backend, 5), 0x5555_5555);
    exec1(&mut env, 0x80c4c084); // r5:4 = deinterleave — 元の対に戻る
    assert_eq!(
        (sem::r_get(&env.backend, 4), sem::r_get(&env.backend, 5)),
        (0xffff_ffff, 0)
    );
    // valignb: (Rss>>>24)|(Rtt<<40)。
    sem::r_set(&mut env.backend, 4, 0x11);
    sem::r_set(&mut env.backend, 5, 0x22);
    sem::r_set(&mut env.backend, 6, 0x33);
    sem::r_set(&mut env.backend, 7, 0x44);
    exec1(&mut env, 0xc006c464); // valignb(r5:4,r7:6,#3)
    assert_eq!(
        (sem::r_get(&env.backend, 4), sem::r_get(&env.backend, 5)),
        (0x0000_4400, 0x0000_1100)
    );
    // vaddh（32 ビット 2 レーン）。
    sem::r_set(&mut env.backend, 4, 0x0002_7fff);
    sem::r_set(&mut env.backend, 5, 0x0001_0002);
    exec1(&mut env, 0xf604c503);
    assert_eq!(sem::r_get(&env.backend, 3), 0x0003_8001);
    exec1(&mut env, 0xf624c503); // :sat → 下位 0x8001→sat→0x7fff
    assert_eq!(sem::r_get(&env.backend, 3), 0x0003_7fff);
}

#[test]
fn hx5_misc() {
    let mut env = run_env();
    // add(pc,#u6) — PC = BASE → BASE+16。
    exec1(&mut env, 0x6a49c803);
    assert_eq!(sem::r_get(&env.backend, 3), BASE as u32 + 0x10);
    // modwrap: 3 mod 5 = 3、6 mod 5 = 1、-1 mod 5 = 4。
    sem::r_set(&mut env.backend, 4, 6);
    sem::r_set(&mut env.backend, 5, 5);
    exec1(&mut env, 0xd3e4c5e3);
    assert_eq!(sem::r_get(&env.backend, 3), 1);
    sem::r_set(&mut env.backend, 4, 0xffff_ffff);
    exec1(&mut env, 0xd3e4c5e3);
    assert_eq!(sem::r_get(&env.backend, 3), 4);
    // max/min/maxu/minu（32 ビット）。
    sem::r_set(&mut env.backend, 4, 0xffff_ffff); // -1
    sem::r_set(&mut env.backend, 5, 7);
    exec1(&mut env, 0xd5c4c503); // r3 = max(r4,r5) — 符号 → 7
    assert_eq!(sem::r_get(&env.backend, 3), 7);
    exec1(&mut env, 0xd5c4c583); // r3 = maxu(r4,r5) — 無符号 → 0xffffffff
    assert_eq!(sem::r_get(&env.backend, 3), 0xffff_ffff);
    exec1(&mut env, 0xd5a5c403); // r3 = min(r4,r5) — 符号 → -1
    assert_eq!(sem::r_get(&env.backend, 3), 0xffff_ffff);
    exec1(&mut env, 0xd5a5c483); // r3 = minu(r4,r5) — 無符号 → 7
    assert_eq!(sem::r_get(&env.backend, 3), 7);
    // sxtw。
    sem::r_set(&mut env.backend, 4, 0xffff_8000);
    exec1(&mut env, 0x8444c004);
    assert_eq!(
        (sem::r_get(&env.backend, 4), sem::r_get(&env.backend, 5)),
        (0xffff_8000, 0xffff_ffff)
    );
    // abs/abs:sat/neg:sat。
    sem::r_set(&mut env.backend, 4, 0x8000_0000);
    exec1(&mut env, 0x8c84c0a3); // abs(r4):sat → 0x7fffffff
    assert_eq!(sem::r_get(&env.backend, 3), 0x7fff_ffff);
    exec1(&mut env, 0x8c84c0c3); // neg(r4):sat → 0x7fffffff
    assert_eq!(sem::r_get(&env.backend, 3), 0x7fff_ffff);
    // 複合三項: r3 = add(r4,add(r5,#-2)) → db64e3c5。
    sem::r_set(&mut env.backend, 4, 10);
    sem::r_set(&mut env.backend, 5, 7);
    exec1(&mut env, 0xdb64e3c5);
    assert_eq!(sem::r_get(&env.backend, 3), 15);
    // r3 = add(r4,sub(#0x12,r5)) → r4 - r5 + 0x12。
    exec1(&mut env, 0xdba4c345);
    assert_eq!(sem::r_get(&env.backend, 3), 21);
    // r3 |= or(r4,#0x12)。
    sem::r_set(&mut env.backend, 3, 1);
    exec1(&mut env, 0xda84c243);
    assert_eq!(sem::r_get(&env.backend, 3), 1 | (10 | 0x12));
}
