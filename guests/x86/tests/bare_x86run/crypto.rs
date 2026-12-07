// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 暗号・ガロア体・ハッシュ拡張命令の実行テストである（AES-NI・PCLMULQDQ・SHA・GFNI・VCRYPTO）。

use super::harness::{ExitOne, X64Exit, bare_x86_env};
use polyisa_cli::run_x86::{self, Outcome};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::{Perms, VirtAddr};
use polyisa_sem::Backend as _;
#[test]
fn run32_aes_pclmul() {
    // AESENC の FIPS-197 既知ベクトル＋IMC/DECLAST による復元、
    // AESKEYGENASSIST、PCLMULQDQ をマップ経路で回す。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // 0x2000: FIPS-197 round[1].start（plaintext ^ k0）。
    // 0x2010: ラウンド鍵 k1。0x2050: PCLMUL 用に全ビット 1。
    env.backend
        .mem
        .write(
            VirtAddr(0x2000),
            &[
                0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0,
                0xe0, 0xf0,
            ],
        )
        .unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2010),
            &[
                0xd6, 0xaa, 0x74, 0xfd, 0xd2, 0xaf, 0x72, 0xfa, 0xda, 0xa6, 0x78, 0xf1, 0xd6, 0xab,
                0x76, 0xfe,
            ],
        )
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2050), &[0xff; 16])
        .unwrap();
    // 0x20a0: PCLMUL のレーン選択用（下位 qword 全 1・上位 qword = 1）。
    env.backend
        .mem
        .write(
            VirtAddr(0x20a0),
            &[
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
        )
        .unwrap();
    let prog: &[u8] = &[
        0x66, 0x0F, 0x28, 0x05, 0x00, 0x20, 0x00, 0x00, // movapd xmm0,[0x2000]
        0x66, 0x0F, 0x28, 0x0D, 0x10, 0x20, 0x00, 0x00, // movapd xmm1,[0x2010]
        0x66, 0x0F, 0x38, 0xDC, 0xC1, // aesenc xmm0,xmm1 → round[2].start
        0x66, 0x0F, 0x29, 0x05, 0x20, 0x20, 0x00, 0x00, // movapd [0x2020],xmm0
        0x66, 0x0F, 0xEF, 0xC1, // pxor xmm0,xmm1   → MixColumns 出力
        0x66, 0x0F, 0x38, 0xDB, 0xC0, // aesimc xmm0,xmm0 → ShiftRows 出力
        0x66, 0x0F, 0xEF, 0xD2, // pxor xmm2,xmm2
        0x66, 0x0F, 0x38, 0xDF, 0xC2, // aesdeclast xmm0,xmm2 → 入力に復元
        0x66, 0x0F, 0x29, 0x05, 0x30, 0x20, 0x00, 0x00, // movapd [0x2030],xmm0
        0x66, 0x0F, 0x3A, 0xDF, 0xD9, 0x02, // aeskeygenassist xmm3,xmm1,2
        0x66, 0x0F, 0x29, 0x1D, 0x40, 0x20, 0x00, 0x00, // movapd [0x2040],xmm3
        0x66, 0x0F, 0x28, 0x25, 0x50, 0x20, 0x00, 0x00, // movapd xmm4,[0x2050]
        0x66, 0x0F, 0x28, 0x2D, 0x50, 0x20, 0x00, 0x00, // movapd xmm5,[0x2050]
        0x66, 0x0F, 0x3A, 0x44, 0xE5, 0x00, // pclmulqdq xmm4,xmm5,0
        0x66, 0x0F, 0x29, 0x25, 0x60, 0x20, 0x00, 0x00, // movapd [0x2060],xmm4
        // AESENCLAST の既知ベクトル（s_row ^ k1）。
        0x66, 0x0F, 0x28, 0x35, 0x00, 0x20, 0x00, 0x00, // movapd xmm6,[0x2000]
        0x66, 0x0F, 0x38, 0xDD, 0xF1, // aesenclast xmm6,xmm1
        0x66, 0x0F, 0x29, 0x35, 0x70, 0x20, 0x00, 0x00, // movapd [0x2070],xmm6
        // AESDEC(x,0) == AESIMC(AESDECLAST(x,0)) で dec 経路を検証。
        0x66, 0x0F, 0x28, 0x35, 0x20, 0x20, 0x00, 0x00, // movapd xmm6,[0x2020]
        0x66, 0x0F, 0x28, 0x3D, 0x20, 0x20, 0x00, 0x00, // movapd xmm7,[0x2020]
        0x66, 0x0F, 0x38, 0xDE, 0xF2, // aesdec xmm6,xmm2
        0x66, 0x0F, 0x38, 0xDF, 0xFA, // aesdeclast xmm7,xmm2
        0x66, 0x0F, 0x38, 0xDB, 0xFF, // aesimc xmm7,xmm7
        0x66, 0x0F, 0x29, 0x35, 0x80, 0x20, 0x00, 0x00, // movapd [0x2080],xmm6
        0x66, 0x0F, 0x29, 0x3D, 0x90, 0x20, 0x00, 0x00, // movapd [0x2090],xmm7
        // imm=0x01: 上位 qword 選択（1 ⊗ 0xFFFF.. = 0xFFFF..）。
        0x66, 0x0F, 0x28, 0x25, 0xA0, 0x20, 0x00, 0x00, // movapd xmm4,[0x20a0]
        0x66, 0x0F, 0x28, 0x2D, 0x50, 0x20, 0x00, 0x00, // movapd xmm5,[0x2050]
        0x66, 0x0F, 0x3A, 0x44, 0xE5, 0x01, // pclmulqdq xmm4,xmm5,0x01
        0x66, 0x0F, 0x29, 0x25, 0xB0, 0x20, 0x00, 0x00, // movapd [0x20b0],xmm4
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(ebx=0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let out = run_x86::run_mode(&mut env, 0x1000, &mut ExitOne, 1000, false);
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut buf = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(0x2020), &mut buf, acc)
        .unwrap();
    // FIPS-197 Appendix B round[2].start。
    assert_eq!(
        buf,
        [
            0x89, 0xd8, 0x10, 0xe8, 0x85, 0x5a, 0xce, 0x68, 0x2d, 0x18, 0x43, 0xd8, 0xcb, 0x12,
            0x8f, 0xe4
        ],
        "aesenc result"
    );
    env.backend
        .mem
        .read(VirtAddr(0x2030), &mut buf, acc)
        .unwrap();
    // pxor→aesimc→aesdeclast で入力に戻る。
    assert_eq!(
        buf,
        [
            0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0,
            0xe0, 0xf0
        ],
        "aesdec round-trip"
    );
    env.backend
        .mem
        .read(VirtAddr(0x2040), &mut buf, acc)
        .unwrap();
    // X1=d2af72fa・X3=d6ab76fe に rcon=2 を掛けた期待値。
    // 下位 dword が SubWord、上位が RotWord(SubWord)^rcon。
    assert_eq!(
        buf,
        [
            0xb5, 0x79, 0x40, 0x2d, 0x7b, 0x40, 0x2d, 0xb5, 0xf6, 0x62, 0x38, 0xbb, 0x60, 0x38,
            0xbb, 0xf6
        ],
        "aeskeygenassist"
    );
    env.backend
        .mem
        .read(VirtAddr(0x2060), &mut buf, acc)
        .unwrap();
    // 0xFFFF.. ⊗ 0xFFFF..: ビット i の項数は i≤63 で i+1、i≥64 で
    // 127-i。奇数になるのは i が偶数のときだけなので全ビットが
    // 0b..0101 = 0x55 の繰り返し。
    assert_eq!(buf, [0x55u8; 16], "pclmulqdq");
    env.backend
        .mem
        .read(VirtAddr(0x2070), &mut buf, acc)
        .unwrap();
    // AESENCLAST: ShiftRows(SubBytes(round[1].start)) ^ k1。
    assert_eq!(
        buf,
        [
            0xb5, 0xf9, 0x94, 0x71, 0xdb, 0xcf, 0x93, 0xfe, 0x17, 0xd6, 0xcf, 0xa0, 0x6c, 0x61,
            0xa6, 0x19
        ],
        "aesenclast"
    );
    env.backend
        .mem
        .read(VirtAddr(0x2080), &mut buf, acc)
        .unwrap();
    let dec = buf;
    env.backend
        .mem
        .read(VirtAddr(0x2090), &mut buf, acc)
        .unwrap();
    // AESDEC(x,0) = InvMix(InvSub(InvShift(x))) = AESIMC(AESDECLAST(x,0))。
    assert_eq!(dec, buf, "aesdec == aesimc(aesdeclast)");
    env.backend
        .mem
        .read(VirtAddr(0x20b0), &mut buf, acc)
        .unwrap();
    // imm=0x01: dst 上位 qword(=1) ⊗ src 下位(=0xFFFF..) = 0xFFFF..。
    assert_eq!(buf[..8], [0xffu8; 8], "pclmulqdq imm=0x01 lo");
    assert_eq!(buf[8..], [0u8; 8], "pclmulqdq imm=0x01 hi");
}

// SHA1RNDS4 の参照実装（SDM の擬似コードそのまま）。
fn ref_sha1rnds4(abcd: [u32; 4], w: [u32; 4], imm: u8) -> [u32; 4] {
    const K: [u32; 4] = [0x5A82_7999, 0x6ED9_EBA1, 0x8F1B_BCDC, 0xCA62_C1D6];
    let k = K[usize::from(imm & 3)];
    let f = |b: u32, c: u32, d: u32| match imm & 3 {
        0 => (b & c) | (!b & d),
        2 => (b & c) | (b & d) | (c & d),
        _ => b ^ c ^ d,
    };
    let (mut a, mut b, mut c, mut d) = (abcd[3], abcd[2], abcd[1], abcd[0]);
    let mut e = w[3];
    for i in 0..4 {
        let add = if i == 0 { e } else { e.wrapping_add(w[3 - i]) };
        let na = f(b, c, d)
            .wrapping_add(a.rotate_left(5))
            .wrapping_add(add)
            .wrapping_add(k);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = na;
    }
    [d, c, b, a]
}

// SHA256RNDS2 の参照実装。cdgh = SRC1、abef = SRC2、wk = XMM0 下位。
fn ref_sha256rnds2(cdgh: [u32; 4], abef: [u32; 4], wk: [u32; 2]) -> [u32; 4] {
    let (mut a, mut b) = (abef[3], abef[2]);
    let (mut c, mut d) = (cdgh[3], cdgh[2]);
    let (mut e, mut f) = (abef[1], abef[0]);
    let (mut g, mut h) = (cdgh[1], cdgh[0]);
    let ch = |x: u32, y: u32, z: u32| (x & y) ^ (!x & z);
    let maj = |x: u32, y: u32, z: u32| (x & y) ^ (x & z) ^ (y & z);
    let s0 = |x: u32| x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22);
    let s1 = |x: u32| x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25);
    for w in wk {
        let t1 = ch(e, f, g)
            .wrapping_add(s1(e))
            .wrapping_add(w)
            .wrapping_add(h);
        let na = t1.wrapping_add(maj(a, b, c)).wrapping_add(s0(a));
        let ne = t1.wrapping_add(d);
        h = g;
        g = f;
        f = e;
        e = ne;
        d = c;
        c = b;
        b = a;
        a = na;
    }
    [f, e, b, a]
}

fn ref_gf8mul(x: u8, y: u8) -> u8 {
    let mut t = 0u16;
    for i in 0..8 {
        if y >> i & 1 != 0 {
            t ^= u16::from(x) << i;
        }
    }
    for i in (8..15).rev() {
        if t >> i & 1 != 0 {
            t ^= 0x11bu16 << (i - 8);
        }
    }
    t as u8
}

fn ref_gf8inv(x: u8) -> u8 {
    let mut r = 1u8;
    let mut t = x;
    for _ in 0..7 {
        t = ref_gf8mul(t, t);
        r = ref_gf8mul(r, t);
    }
    r
}

#[test]
fn run32_sha_gfni() {
    // SHA-NI・GFNI をマップ経路で回し、スカラ参照実装と比較する。
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    // 0x2000: SHA1 の IV (A,B,C,D)（dword3..0 = A..D）。
    let sha1_state: [u32; 4] = [0x1032_5476, 0x98BA_DCFE, 0xEFCD_AB89, 0x6745_2301];
    let mut buf = Vec::new();
    for w in sha1_state {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2000), &buf).unwrap();
    // 0x2010: SHA1 の W0E..W3（任意値）。
    let sha1_w: [u32; 4] = [0x0c0d_0e0f, 0x0809_0a0b, 0x0405_0607, 0x0001_0203];
    buf.clear();
    for w in sha1_w {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2010), &buf).unwrap();
    // 0x2020: SHA256 の (C,D,G,H)。0x2030: (A,B,E,F)。0x2040: WK。
    let sha256_cdgh: [u32; 4] = [0x5be0_cd19, 0x1f83_d9ab, 0xa54f_f53a, 0x3c6e_f372];
    let sha256_abef: [u32; 4] = [0x9b05_688c, 0x510e_527f, 0xbb67_ae85, 0x6a09_e667];
    let sha256_wk: [u32; 4] = [0x0001_0203, 0x0405_0607, 0x0809_0a0b, 0x0c0d_0e0f];
    buf.clear();
    for w in sha256_cdgh {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2020), &buf).unwrap();
    buf.clear();
    for w in sha256_abef {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2030), &buf).unwrap();
    buf.clear();
    for w in sha256_wk {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    env.backend.mem.write(VirtAddr(0x2040), &buf).unwrap();
    // 0x2060: GFNI 用バイト列 0x00-0x0E + 0x95（inv 既知値用）。
    // 0x2070: 恒等行列 qword×2。
    buf = (0u8..15).chain([0x95]).collect();
    env.backend.mem.write(VirtAddr(0x2060), &buf).unwrap();
    env.backend
        .mem
        .write(
            VirtAddr(0x2070),
            &[
                0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01, 0x80, 0x40, 0x20, 0x10, 0x08, 0x04,
                0x02, 0x01,
            ],
        )
        .unwrap();
    let prog: &[u8] = &[
        // SHA1RNDS4 imm=0（f0/K0）。
        0x66, 0x0F, 0x28, 0x05, 0x00, 0x20, 0x00, 0x00, // movapd xmm0,[0x2000]
        0x66, 0x0F, 0x28, 0x0D, 0x10, 0x20, 0x00, 0x00, // movapd xmm1,[0x2010]
        0x0F, 0x3A, 0xCC, 0xC1, 0x00, // sha1rnds4 xmm0,xmm1,0
        0x66, 0x0F, 0x29, 0x05, 0x80, 0x20, 0x00, 0x00, // movapd [0x2080],xmm0
        // SHA1NEXTE/MSG1/MSG2（状態と W を元のまま使う）。
        0x66, 0x0F, 0x28, 0x05, 0x00, 0x20, 0x00, 0x00, // movapd xmm0,[0x2000]
        0x0F, 0x38, 0xC8, 0xC1, // sha1nexte xmm0,xmm1
        0x66, 0x0F, 0x29, 0x05, 0x90, 0x20, 0x00, 0x00, // movapd [0x2090],xmm0
        0x66, 0x0F, 0x28, 0x05, 0x00, 0x20, 0x00, 0x00, // movapd xmm0,[0x2000]
        0x0F, 0x38, 0xC9, 0xC1, // sha1msg1 xmm0,xmm1
        0x66, 0x0F, 0x29, 0x05, 0xA0, 0x20, 0x00, 0x00, // movapd [0x20a0],xmm0
        0x66, 0x0F, 0x28, 0x05, 0x00, 0x20, 0x00, 0x00, // movapd xmm0,[0x2000]
        0x0F, 0x38, 0xCA, 0xC1, // sha1msg2 xmm0,xmm1
        0x66, 0x0F, 0x29, 0x05, 0xB0, 0x20, 0x00, 0x00, // movapd [0x20b0],xmm0
        // SHA256RNDS2。xmm1=dst(CDGH)、xmm2=src(ABEF)、xmm0=WK。
        0x66, 0x0F, 0x28, 0x05, 0x40, 0x20, 0x00, 0x00, // movapd xmm0,[0x2040]
        0x66, 0x0F, 0x28, 0x0D, 0x20, 0x20, 0x00, 0x00, // movapd xmm1,[0x2020]
        0x66, 0x0F, 0x28, 0x15, 0x30, 0x20, 0x00, 0x00, // movapd xmm2,[0x2030]
        0x0F, 0x38, 0xCB, 0xCA, // sha256rnds2 xmm1,xmm2
        0x66, 0x0F, 0x29, 0x0D, 0xC0, 0x20, 0x00, 0x00, // movapd [0x20c0],xmm1
        // SHA256MSG1/MSG2。xmm0=[0x2040]、xmm1=[0x2020] を再利用。
        0x66, 0x0F, 0x28, 0x05, 0x40, 0x20, 0x00, 0x00, // movapd xmm0,[0x2040]
        0x66, 0x0F, 0x28, 0x0D, 0x20, 0x20, 0x00, 0x00, // movapd xmm1,[0x2020]
        0x0F, 0x38, 0xCC, 0xC1, // sha256msg1 xmm0,xmm1
        0x66, 0x0F, 0x29, 0x05, 0xD0, 0x20, 0x00, 0x00, // movapd [0x20d0],xmm0
        0x0F, 0x38, 0xCD, 0xC1, // sha256msg2 xmm0,xmm1
        0x66, 0x0F, 0x29, 0x05, 0xE0, 0x20, 0x00, 0x00, // movapd [0x20e0],xmm0
        // GFNI: gf2p8mulb（各バイトの GF 乗算）、affine は恒等行列。
        0x66, 0x0F, 0x28, 0x25, 0x60, 0x20, 0x00, 0x00, // movapd xmm4,[0x2060]
        0x66, 0x0F, 0x28, 0x2D, 0x60, 0x20, 0x00, 0x00, // movapd xmm5,[0x2060]
        0x66, 0x0F, 0x28, 0x35, 0x70, 0x20, 0x00, 0x00, // movapd xmm6,[0x2070]
        0x66, 0x0F, 0x28, 0x3D, 0x60, 0x20, 0x00, 0x00, // movapd xmm7,[0x2060]
        0x66, 0x0F, 0x38, 0xCF, 0xE5, // gf2p8mulb xmm4,xmm5
        0x66, 0x0F, 0x29, 0x25, 0xF0, 0x20, 0x00, 0x00, // movapd [0x20f0],xmm4
        0x66, 0x0F, 0x3A, 0xCE, 0xFE, 0x00, // gf2p8affineqb xmm7,xmm6,0
        0x66, 0x0F, 0x29, 0x3D, 0x00, 0x21, 0x00, 0x00, // movapd [0x2100],xmm7
        0x66, 0x0F, 0x3A, 0xCF, 0xFE, 0x00, // gf2p8affineinvqb xmm7,xmm6,0
        0x66, 0x0F, 0x29, 0x3D, 0x10, 0x21, 0x00, 0x00, // movapd [0x2110],xmm7
        // SHA1RNDS4 imm=1（f1/K1）。
        0x66, 0x0F, 0x28, 0x05, 0x00, 0x20, 0x00, 0x00, // movapd xmm0,[0x2000]
        0x66, 0x0F, 0x28, 0x0D, 0x10, 0x20, 0x00, 0x00, // movapd xmm1,[0x2010]
        0x0F, 0x3A, 0xCC, 0xC1, 0x01, // sha1rnds4 xmm0,xmm1,1
        0x66, 0x0F, 0x29, 0x05, 0x20, 0x21, 0x00, 0x00, // movapd [0x2120],xmm0
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax,1
        0xCD, 0x80, // int 0x80 → exit(ebx=0)
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    env.backend.set(Gpr(4).state(), 0x2000);
    let out = run_x86::run_mode(&mut env, 0x1000, &mut ExitOne, 1000, false);
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let read = |env: &BareEnv, a: u64| {
        let mut v = [0u8; 16];
        env.backend.mem.read(VirtAddr(a), &mut v, acc).unwrap();
        v
    };
    let dws = |v: &[u8; 16]| {
        [
            u32::from_le_bytes(v[0..4].try_into().unwrap()),
            u32::from_le_bytes(v[4..8].try_into().unwrap()),
            u32::from_le_bytes(v[8..12].try_into().unwrap()),
            u32::from_le_bytes(v[12..16].try_into().unwrap()),
        ]
    };
    // SHA1RNDS4: imm=0 の 4 ラウンド。
    let exp = ref_sha1rnds4(sha1_state, sha1_w, 0);
    assert_eq!(dws(&read(&env, 0x2080)), exp, "sha1rnds4");
    // SHA1NEXTE: 上位 dword に rol30(A) を加算。
    let mut exp = sha1_w;
    exp[3] = exp[3].wrapping_add(sha1_state[3].rotate_left(30));
    assert_eq!(dws(&read(&env, 0x2090)), exp, "sha1nexte");
    // SHA1MSG1。DEST[127:96]=W2^W0、DEST[95:64]=W3^W1、
    // DEST[63:32]=W4^W2、DEST[31:0]=W5^W3（SDM の W 番号）。
    let exp = [
        sha1_w[2] ^ sha1_state[0],
        sha1_w[3] ^ sha1_state[1],
        sha1_state[0] ^ sha1_state[2],
        sha1_state[1] ^ sha1_state[3],
    ];
    assert_eq!(dws(&read(&env, 0x20a0)), exp, "sha1msg1");
    // SHA1MSG2。
    let w13 = sha1_w[2];
    let w14 = sha1_w[1];
    let w15 = sha1_w[0];
    let w16 = (sha1_state[3] ^ w13).rotate_left(1);
    let w17 = (sha1_state[2] ^ w14).rotate_left(1);
    let w18 = (sha1_state[1] ^ w15).rotate_left(1);
    let w19 = (sha1_state[0] ^ w16).rotate_left(1);
    assert_eq!(dws(&read(&env, 0x20b0)), [w19, w18, w17, w16], "sha1msg2");
    // SHA256RNDS2。
    let exp = ref_sha256rnds2(sha256_cdgh, sha256_abef, [sha256_wk[0], sha256_wk[1]]);
    assert_eq!(dws(&read(&env, 0x20c0)), exp, "sha256rnds2");
    // SHA256MSG1: DEST[i] = W_(i-1) + σ0(W_?)（参照式）。
    let s0 = |x: u32| x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3);
    let w = sha256_wk;
    let exp = [
        w[0].wrapping_add(s0(w[1])),
        w[1].wrapping_add(s0(w[2])),
        w[2].wrapping_add(s0(w[3])),
        w[3].wrapping_add(s0(sha256_cdgh[0])),
    ];
    assert_eq!(dws(&read(&env, 0x20d0)), exp, "sha256msg1");
    // SHA256MSG2。SRC1 は直前の msg1 で書き換えられた xmm0。
    let s1f = |x: u32| x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10);
    let w14 = sha256_cdgh[2];
    let w15 = sha256_cdgh[3];
    let w16 = exp[0].wrapping_add(s1f(w14));
    let w17 = exp[1].wrapping_add(s1f(w15));
    let w18 = exp[2].wrapping_add(s1f(w16));
    let w19 = exp[3].wrapping_add(s1f(w17));
    assert_eq!(dws(&read(&env, 0x20e0)), [w16, w17, w18, w19], "sha256msg2");
    // GF2P8MULB: 各バイトの自乗。
    let gfin: Vec<u8> = (0u8..15).chain([0x95]).collect();
    let mul = read(&env, 0x20f0);
    for (i, v) in mul.iter().enumerate() {
        assert_eq!(*v, ref_gf8mul(gfin[i], gfin[i]), "gf2p8mulb byte {i}");
    }
    // GF2P8AFFINEQB: 恒等行列＋imm=0 なので入力そのまま。
    assert_eq!(read(&env, 0x2100), gfin.as_slice(), "gf2p8affineqb");
    // GF2P8AFFINEINVQB: 恒等行列＋imm=0 なので GF 逆元。
    let inv = read(&env, 0x2110);
    for (i, v) in inv.iter().enumerate() {
        assert_eq!(*v, ref_gf8inv(gfin[i]), "gf2p8affineinvqb byte {i}");
    }
    // SDM の既知値: inv(0x95) = 0x8A。
    assert_eq!(inv[15], 0x8A, "gf2p8affineinvqb inv(0x95)");
    // SHA1RNDS4: imm=1（f1=parity、K=0x6ED9EBA1）。
    let exp = ref_sha1rnds4(sha1_state, sha1_w, 1);
    assert_eq!(dws(&read(&env, 0x2120)), exp, "sha1rnds4 imm=1");
}

#[test]
fn run64_vex_pclmul() {
    // VPCLMULQDQ。imm の qword 選択と ymm のレーン独立性を見る。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3") | polyisa_guest_x86::FEAT_VPCLMULQDQ;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let qv = |a: &[u64]| -> Vec<u8> { a.iter().flat_map(|f| f.to_le_bytes()).collect() };
    env.backend
        .mem
        .write(VirtAddr(0x2000), &qv(&[3, 5, 11, 13]))
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2020), &qv(&[7, 9, 15, 17]))
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0xC5, 0xFE, 0x6F, 0x00, // vmovdqu ymm0,[rax]
        0xC5, 0xFE, 0x6F, 0x48, 0x20, // vmovdqu ymm1,[rax+0x20]
        0xC4, 0xE3, 0x79, 0x44, 0xD1, 0x00, // vpclmulqdq xmm2,xmm0,xmm1,0
        0xC5, 0xFA, 0x7F, 0x13, // vmovdqu [rbx],xmm2
        0xC4, 0xE3, 0x79, 0x44, 0x18, 0x11, // vpclmulqdq xmm3,xmm0,[rax],0x11
        0xC5, 0xFA, 0x7F, 0x5B, 0x10, // vmovdqu [rbx+0x10],xmm3
        0xC4, 0xE3, 0x7D, 0x44, 0xE1, 0x00, // vpclmulqdq ymm4,ymm0,ymm1,0
        0xC5, 0xFE, 0x7F, 0x63, 0x20, // vmovdqu [rbx+0x20],ymm4
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0x40];
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    for (at, e) in [(0usize, 9u64), (16, 17), (32, 9), (48, 0x69)] {
        let got = u64::from_le_bytes(v[at..at + 8].try_into().unwrap());
        assert_eq!(got, e, "pclmul qword at {at:#x}");
    }
}

#[test]
fn run64_vex_aesenc() {
    // VAESENC の FIPS-197 既知ベクトル。xmm 形・メモリ形・ymm の
    // 2 レーンを同じ入力で確かめる。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3") | polyisa_guest_x86::FEAT_VAES;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let x = [
        0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0,
        0xf0,
    ];
    let k = [
        0xd6, 0xaa, 0x74, 0xfd, 0xd2, 0xaf, 0x72, 0xfa, 0xda, 0xa6, 0x78, 0xf1, 0xd6, 0xab, 0x76,
        0xfe,
    ];
    env.backend
        .mem
        .write(VirtAddr(0x2040), &[x, x].concat())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2060), &[k, k].concat())
        .unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0xC5, 0xFE, 0x6F, 0x40, 0x40, // vmovdqu ymm0,[rax+0x40]
        0xC5, 0xFE, 0x6F, 0x48, 0x60, // vmovdqu ymm1,[rax+0x60]
        0xC4, 0xE2, 0x79, 0xDC, 0xD1, // vaesenc xmm2,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x13, // vmovdqu [rbx],xmm2
        0xC4, 0xE2, 0x79, 0xDC, 0x58, 0x60, // vaesenc xmm3,xmm0,[rax+0x60]
        0xC5, 0xFA, 0x7F, 0x5B, 0x10, // vmovdqu [rbx+0x10],xmm3
        0xC4, 0xE2, 0x7D, 0xDC, 0xE9, // vaesenc ymm5,ymm0,ymm1
        0xC5, 0xFE, 0x7F, 0x6B, 0x20, // vmovdqu [rbx+0x20],ymm5
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let expect = [
        0x89, 0xd8, 0x10, 0xe8, 0x85, 0x5a, 0xce, 0x68, 0x2d, 0x18, 0x43, 0xd8, 0xcb, 0x12, 0x8f,
        0xe4,
    ];
    let mut v = [0u8; 0x40];
    env.backend.mem.read(VirtAddr(0x2100), &mut v, acc).unwrap();
    assert_eq!(&v[..16], &expect[..], "vaesenc xmm");
    assert_eq!(&v[16..32], &expect[..], "vaesenc xmm mem");
    assert_eq!(&v[32..48], &expect[..], "vaesenc ymm low");
    assert_eq!(&v[48..64], &expect[..], "vaesenc ymm high");
}

#[test]
fn run64_vex_aeskey_gfni() {
    // VAESKEYGENASSIST と GFNI の VEX 形。GF2P8MULB は ymm の
    // 2 レーン、affine は恒等行列でデータ/行列のオペランド順を見る。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_VAES
        | polyisa_guest_x86::FEAT_GFNI;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    let key = [
        0xd6, 0xaa, 0x74, 0xfd, 0xd2, 0xaf, 0x72, 0xfa, 0xda, 0xa6, 0x78, 0xf1, 0xd6, 0xab, 0x76,
        0xfe,
    ];
    env.backend.mem.write(VirtAddr(0x2000), &key).unwrap();
    let gfin: Vec<u8> = (0u8..15).chain([0x95]).collect();
    env.backend
        .mem
        .write(VirtAddr(0x2020), &[gfin.clone(), gfin.clone()].concat())
        .unwrap();
    env.backend
        .mem
        .write(VirtAddr(0x2040), &[gfin.clone(), gfin.clone()].concat())
        .unwrap();
    let idq = [0x80, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01];
    let id32 = idq.repeat(4);
    env.backend.mem.write(VirtAddr(0x2060), &id32).unwrap();
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rax,0x2000
        0x48, 0xBB, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // movabs rbx,0x2100
        0xC5, 0xFA, 0x6F, 0x08, // vmovdqu xmm1,[rax]
        0xC4, 0xE3, 0x79, 0xDF, 0xD1, 0x02, // vaeskeygenassist xmm2,xmm1,2
        0xC5, 0xFE, 0x7F, 0x13, // vmovdqu [rbx],ymm2（上位は 0 化を見る）
        0xC5, 0xFE, 0x6F, 0x40, 0x20, // vmovdqu ymm0,[rax+0x20]
        0xC5, 0xFE, 0x6F, 0x48, 0x40, // vmovdqu ymm1,[rax+0x40]
        0xC4, 0xE2, 0x79, 0xCF, 0xD1, // vgf2p8mulb xmm2,xmm0,xmm1
        0xC5, 0xFA, 0x7F, 0x53, 0x20, // vmovdqu [rbx+0x20],xmm2
        0xC4, 0xE2, 0x7D, 0xCF, 0xE9, // vgf2p8mulb ymm5,ymm0,ymm1
        0xC5, 0xFE, 0x7F, 0x6B, 0x30, // vmovdqu [rbx+0x30],ymm5
        0xC5, 0xFA, 0x6F, 0x48, 0x60, // vmovdqu xmm1,[rax+0x60]
        0xC4, 0xE3, 0xF9, 0xCE, 0xD9, 0x00, // vgf2p8affineqb xmm3,xmm0,xmm1,0
        0xC5, 0xFA, 0x7F, 0x5B, 0x50, // vmovdqu [rbx+0x50],xmm3
        0xC4, 0xE3, 0xF9, 0xCF, 0xE1, 0x00, // vgf2p8affineinvqb xmm4,xmm0,xmm1,0
        0xC5, 0xFA, 0x7F, 0x63, 0x60, // vmovdqu [rbx+0x60],xmm4
        0x48, 0xC7, 0xC0, 0x3C, 0x00, 0x00, 0x00, // mov rax,60
        0x48, 0x31, 0xFF, // xor rdi,rdi
        0x0F, 0x05, // syscall
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        100,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let read = |a: u64| {
        let mut v = [0u8; 16];
        env.backend.mem.read(VirtAddr(a), &mut v, acc).unwrap();
        v
    };
    let key_expect = [
        0xb5, 0x79, 0x40, 0x2d, 0x7b, 0x40, 0x2d, 0xb5, 0xf6, 0x62, 0x38, 0xbb, 0x60, 0x38, 0xbb,
        0xf6,
    ];
    assert_eq!(read(0x2100), key_expect, "vaeskeygenassist");
    assert_eq!(
        read(0x2110),
        [0u8; 16],
        "vaeskeygenassist xmm は ymm 上位を 0 化"
    );
    let mulx = read(0x2120);
    for (i, v) in mulx.iter().enumerate() {
        assert_eq!(*v, ref_gf8mul(gfin[i], gfin[i]), "vgf2p8mulb xmm byte {i}");
    }
    let mut wide = [0u8; 32];
    env.backend
        .mem
        .read(VirtAddr(0x2130), &mut wide, acc)
        .unwrap();
    for lane in 0..2 {
        for (i, x) in gfin.iter().enumerate() {
            let at = lane * 16 + i;
            assert_eq!(wide[at], ref_gf8mul(*x, *x), "vgf2p8mulb ymm byte {at}");
        }
    }
    assert_eq!(read(0x2150), gfin.as_slice(), "vgf2p8affineqb identity");
    let inv = read(0x2160);
    for (i, v) in inv.iter().enumerate() {
        assert_eq!(*v, ref_gf8inv(gfin[i]), "vgf2p8affineinvqb byte {i}");
    }
}

#[test]
fn run64_vcrypto_sha_sm() {
    // SHA512/SM3/SM4 の代表形。SHA512 は状態語の配置、SM3 は
    // dest 入力、SM4 は 128 ビットレーン独立性を固定ベクトルで見る。
    let feats = polyisa_guest_x86::model_feats("x86_64_v3")
        | polyisa_guest_x86::FEAT_SHA512
        | polyisa_guest_x86::FEAT_SM3
        | polyisa_guest_x86::FEAT_SM4;
    let mut env = bare_x86_env();
    let rwx = Perms(Perms::R.0 | Perms::W.0 | Perms::X.0);
    env.backend.mem.map(VirtAddr(0x1000), 1, rwx).unwrap();
    env.backend.mem.map(VirtAddr(0x2000), 1, Perms::RW).unwrap();
    env.backend.set(Gpr(4).state(), 0x2800);
    env.backend.set(polyisa_guest_x86::sem::fcw_ref(), 0x037F);
    env.backend.set(polyisa_guest_x86::sem::mxcsr_ref(), 0x1F80);
    env.backend.set(polyisa_guest_x86::sem::xcr0_ref(), 7);
    fn wq(env: &mut BareEnv, at: u64, xs: &[u64]) {
        let mut v = Vec::new();
        for x in xs {
            v.extend(x.to_le_bytes());
        }
        env.backend.mem.write(VirtAddr(at), &v).unwrap();
    }
    fn wd(env: &mut BareEnv, at: u64, xs: &[u32]) {
        let mut v = Vec::new();
        for x in xs {
            v.extend(x.to_le_bytes());
        }
        env.backend.mem.write(VirtAddr(at), &v).unwrap();
    }
    wq(
        &mut env,
        0x2000,
        &[
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x1111_1111_1111_1111,
            0x2222_2222_2222_2222,
        ],
    );
    wq(
        &mut env,
        0x2020,
        &[
            0x3333_3333_3333_3333,
            0x4444_4444_4444_4444,
            0x5555_5555_5555_5555,
            0x6666_6666_6666_6666,
        ],
    );
    wq(
        &mut env,
        0x2040,
        &[0x7777_7777_7777_7777, 0x8888_8888_8888_8888],
    );
    wq(&mut env, 0x2050, &[1, 2, 3, 4]);
    wq(&mut env, 0x2070, &[5, 0]);
    wq(&mut env, 0x2080, &[1, 2, 3, 4]);
    wq(&mut env, 0x20a0, &[0, 0, 14, 15]);
    wd(&mut env, 0x20c0, &[10, 11, 12, 13]);
    wd(&mut env, 0x20d0, &[20, 21, 22, 23]);
    wd(&mut env, 0x20e0, &[30, 31, 32, 33]);
    wd(&mut env, 0x20f0, &[40, 41, 42, 43]);
    wd(&mut env, 0x2100, &[50, 51, 52, 53]);
    wd(&mut env, 0x2110, &[60, 61, 62, 63]);
    wd(&mut env, 0x2120, &[1, 2, 3, 4, 5, 6, 7, 8]);
    wd(&mut env, 0x2140, &[9, 10, 11, 12, 13, 14, 15, 16]);
    wd(&mut env, 0x2160, &[17, 18, 19, 20, 21, 22, 23, 24]);
    wd(&mut env, 0x2180, &[25, 26, 27, 28, 29, 30, 31, 32]);
    let prog: &[u8] = &[
        0x48, 0xB8, 0x00, 0x20, 0, 0, 0, 0, 0, 0, 0x48, 0xBB, 0x00, 0x28, 0, 0, 0, 0, 0, 0, 0xC5,
        0xFE, 0x6F, 0x08, 0xC5, 0xFE, 0x6F, 0x50, 0x20, 0xC5, 0xFA, 0x6F, 0x58, 0x40, 0xC4, 0xE2,
        0x6F, 0xCB, 0xCB, 0xC5, 0xFE, 0x7F, 0x0B, 0xC5, 0xFE, 0x6F, 0x60, 0x50, 0xC5, 0xFA, 0x6F,
        0x68, 0x70, 0xC4, 0xE2, 0x7F, 0xCC, 0xE5, 0xC5, 0xFE, 0x7F, 0x63, 0x20, 0xC5, 0xFE, 0x6F,
        0xB0, 0x80, 0, 0, 0, 0xC5, 0xFE, 0x6F, 0xB8, 0xA0, 0, 0, 0, 0xC4, 0xE2, 0x7F, 0xCD, 0xF7,
        0xC5, 0xFE, 0x7F, 0x73, 0x40, 0xC5, 0xFA, 0x6F, 0x88, 0xC0, 0, 0, 0, 0xC5, 0xFA, 0x6F,
        0x90, 0xD0, 0, 0, 0, 0xC5, 0xFA, 0x6F, 0x98, 0xE0, 0, 0, 0, 0xC4, 0xE2, 0x68, 0xDA, 0xCB,
        0xC5, 0xFA, 0x7F, 0x4B, 0x60, 0xC5, 0xFA, 0x6F, 0x88, 0xF0, 0, 0, 0, 0xC5, 0xFA, 0x6F,
        0x90, 0x00, 0x01, 0, 0, 0xC5, 0xFA, 0x6F, 0x98, 0x10, 0x01, 0, 0, 0xC4, 0xE2, 0x69, 0xDA,
        0xCB, 0xC5, 0xFA, 0x7F, 0x4B, 0x70, 0xC5, 0xFE, 0x6F, 0x90, 0x20, 0x01, 0, 0, 0xC5, 0xFE,
        0x6F, 0x98, 0x40, 0x01, 0, 0, 0xC4, 0xE2, 0x6E, 0xDA, 0xCB, 0xC5, 0xFE, 0x7F, 0x8B, 0x80,
        0, 0, 0, 0xC5, 0xFE, 0x6F, 0x90, 0x60, 0x01, 0, 0, 0xC5, 0xFE, 0x6F, 0x98, 0x80, 0x01, 0,
        0, 0xC4, 0xE2, 0x6F, 0xDA, 0xCB, 0xC5, 0xFE, 0x7F, 0x8B, 0xA0, 0, 0, 0, 0x48, 0xC7, 0xC0,
        0x3C, 0, 0, 0, 0x48, 0x31, 0xFF, 0x0F, 0x05,
    ];
    env.backend.mem.write(VirtAddr(0x1000), prog).unwrap();
    let mut sys = X64Exit;
    let out = run_x86::run_mode_ex(
        &mut env,
        0x1000,
        &mut sys,
        300,
        true,
        feats,
        &polyisa_guest_x86::model_params("x86_64_v3"),
    );
    assert_eq!(out, Outcome::Exit(0));
    let acc = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Unaligned,
        kind: polyisa_mem::AccessKind::DataRead,
    };
    let mut v = [0u8; 0xc0];
    env.backend.mem.read(VirtAddr(0x2800), &mut v, acc).unwrap();
    let q = |at: usize| u64::from_le_bytes(v[at..at + 8].try_into().unwrap());
    let d = |at: usize| u32::from_le_bytes(v[at..at + 4].try_into().unwrap());
    for (i, e) in [
        0x6666_aaaa_6666_aaa9u64,
        0x5419_69aa_cb04_2122,
        0xeeef_3332_eeef_3331,
        0xc8f3_e0b4_05de_97f9,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(q(i * 8), e, "sha512rnds2 q{i}");
    }
    for (i, e) in [
        0x0200_0000_0000_0002u64,
        0x8300_0000_0000_0003,
        0x0400_0000_0000_0005,
        0x8500_0000_0000_0006,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(q(0x20 + i * 8), e, "sha512msg1 q{i}");
    }
    for (i, e) in [
        0x0001_c000_0000_0071u64,
        0x0001_e000_0000_007a,
        0x0000_2700_3800_038c,
        0x0000_4780_3c00_03d5,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(q(0x40 + i * 8), e, "sha512msg2 q{i}");
    }
    for (i, e) in [0x0a00_0511u32, 0x4a00_8551, 0x961d_05a9, 0x1616_002c]
        .into_iter()
        .enumerate()
    {
        assert_eq!(d(0x60 + i * 4), e, "sm3msg1 d{i}");
    }
    for (i, e) in [0x1914u32, 0x1994, 0x1a14, 0x0c8c_59d1]
        .into_iter()
        .enumerate()
    {
        assert_eq!(d(0x70 + i * 4), e, "sm3msg2 d{i}");
    }
    for (i, e) in [
        0x1878_a798u32,
        0x3c1f_d34f,
        0x548f_fc55,
        0xeaed_2b4c,
        0x6a64_2778,
        0x081b_8401,
        0xaf40_600b,
        0xc5ef_035b,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(d(0x80 + i * 4), e, "sm4key4 d{i}");
    }
    for (i, e) in [
        0xa6a0_a04cu32,
        0x8879_f297,
        0x6c9a_d4c2,
        0xcace_3e24,
        0x4133_333c,
        0xd793_85f4,
        0xe72a_a03f,
        0x64dc_139e,
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(d(0xa0 + i * 4), e, "sm4rnds4 d{i}");
    }
}
