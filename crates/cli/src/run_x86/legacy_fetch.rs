// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 従来経路の可変長命令長判定（1〜15 バイトの境界算出）である。

pub(super) fn fetch_len(
    first: u8,
    second: Option<u8>,
    third: Option<u8>,
    fourth: Option<u8>,
    has66: bool,
    rex_w: bool,
    is64: bool,
) -> Option<u64> {
    match first {
        0x90
        | 0x91..=0x97
        | 0x40..=0x4F
        | 0x50..=0x5F
        | 0xC3
        | 0xC9
        | 0x98
        | 0x99
        | 0xF4
        | 0xFC
        | 0xFD => Some(1),
        0x6A | 0xB0..=0xB7 => Some(2),
        // RET imm16 (C2 iw)。i386 musl の stdcall 風呼出し。
        0xC2 => Some(3),
        0x68 => Some(5),
        0xEB | 0x70 | 0x71 | 0x72 | 0x73 | 0x74 | 0x75 | 0x76 | 0x77 | 0x78 | 0x79 | 0x7A
        | 0x7B | 0x7C | 0x7D | 0x7E | 0x7F | 0xE2 | 0xE3 | 0xCD | 0x3C | 0x0C | 0x14 => Some(2),
        0x05 | 0x2D | 0xE8 | 0xE9 | 0x35 => Some(5),
        // MOV moffs (A0-A3)。i386 は moffs32 (5B)、x64 は moffs64 (9B)。i386 musl の a3 対応。
        0xA0..=0xA3 => {
            if is64 {
                Some(9)
            } else {
                Some(5)
            }
        }
        // 0xA9 (TEST EAX,imm32)。66 接頭辞では TEST AX,imm16 (3B)。blkid 0x47d8f3。
        0xA9 => {
            if has66 {
                Some(3)
            } else {
                Some(5)
            }
        }
        // 0x0D (OR EAX,imm32)。66 接頭辞では OR AX,imm16 (3B)。seq 0x4d74c9。
        0x0D => {
            if has66 {
                Some(3)
            } else {
                Some(5)
            }
        }
        // 0x25 (AND EAX,imm32)。66 接頭辞では AND AX,imm16 (3B)。
        0x25 => {
            if has66 {
                Some(3)
            } else {
                Some(5)
            }
        }
        // 0x3D (CMP EAX,imm32)。66 接頭辞では CMP AX,imm16 (3B)。
        0x3D => {
            if has66 {
                Some(3)
            } else {
                Some(5)
            }
        }
        0xB8..=0xBF => {
            if rex_w {
                Some(9)
            } else {
                Some(5)
            }
        }
        0xA8 => Some(2),
        // 0F 1E (ENDBR64) は 3B、0F 1F (NOP r/m) は ModRM で長さが決まる。
        // SIB 付き NOP は未対応。XMM・MOVUPS・near Jcc を受け付ける。
        // 2バイトオペコードでは second=opcode2、third=ModRM、fourth=SIB である。
        0x0F => {
            let s = second?;
            if s == 0x05 || s == 0xA2 {
                Some(2)
            } else if s == 0x1E {
                Some(3)
            } else if s == 0x1F {
                let m = third?;
                let (md, rm) = (m >> 6, m & 7);
                if rm == 4 {
                    let t = fourth?;
                    let disp = match md {
                        1 => 1,
                        2 => 4,
                        _ => {
                            if t & 7 == 5 {
                                4
                            } else {
                                0
                            }
                        }
                    };
                    Some(4 + disp)
                } else {
                    Some(
                        3 + match md {
                            1 => 1,
                            2 => 4,
                            _ => {
                                if rm == 5 {
                                    4
                                } else {
                                    0
                                }
                            }
                        },
                    )
                }
            } else if (0x40..=0x4F).contains(&s) {
                // CMOVcc (0F 40-4F /r)。reg-direct 3B、mod=10 RBP+disp32 7B、mod=00 RIP 7B、
                // mod=01 SIB+disp8 no_index 5B、mod=00 SIB no_index 4B.
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if rm == 5 && (md == 2 || md == 0) {
                    Some(7)
                } else if md == 1 && rm == 4 {
                    let t = fourth?;
                    // no_index (index=100) のみ。
                    if (t >> 3) & 7 == 4 { Some(5) } else { None }
                } else if md == 2 && rm == 4 {
                    let t = fourth?;
                    // CMOVNE SIB+disp32 no_index。free 0x44801c の cmovne 0x88(%rsp), %ecx。8B.
                    if (t >> 3) & 7 == 4 { Some(8) } else { None }
                } else if md == 0 && rm == 4 {
                    let t = fourth?;
                    // no_index かつ base≠5。cut 0x492257 の cmovll (%rsp), %r10d。4B.
                    if (t >> 3) & 7 == 4 && t & 7 != 5 {
                        Some(4)
                    } else {
                        None
                    }
                } else if (s == 0x46 || s == 0x45 || s == 0x43) && md == 1 && rm != 4 {
                    // CMOVBE / CMOVNE / CMOVAE [base+disp8]。dc 0x40bc13 の cmovae rax, [rsi+8]。
                    Some(4)
                } else if s == 0x46 && md == 0 && rm != 4 && rm != 5 {
                    // CMOVBE r, [base] (0F 46 mod=00)。gunzip 0x48a025 の cmovbe edx, [r8]。3B。
                    Some(3)
                } else {
                    None
                }
            } else if (0x90..=0x9F).contains(&s) {
                // SETcc r/m8 (0F 90-9F /r)。reg-direct 3B、94 mod=10 [base+disp32] 7B、
                // 94 mod=01 [base+disp8] 4B (grep 0x442245 対応)、95 mod=10 7B (grep 0x43ddc1 対応)、
                // 9E mod=10 [base+disp32] 7B (grep 0x43e091 対応)、
                // 94/95 SIB mod=01 [base+index*scale+disp8] 5B (df 0x5a797e・ls -l 対応).
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if s == 0x94 && md == 2 {
                    Some(7)
                } else if s == 0x94 && md == 0 && rm == 5 {
                    // SETE [rip+disp32]。hdparm 0x417940。
                    Some(7)
                } else if s == 0x94 && md == 1 && rm != 4 {
                    Some(4)
                } else if (s == 0x95 || s == 0x9E) && md == 2 && rm != 4 {
                    // 95 mod=10 (grep 0x43ddc1)、9E mod=10 (grep 0x43e091)。共に 7B.
                    Some(7)
                } else if (s == 0x94 || s == 0x95) && md == 1 && rm == 4 {
                    // 94 SIB mod=01 (df 0x5a797e)、95 SIB mod=01 (ls -l)。共に 5B.
                    let _ = fourth?;
                    Some(5)
                } else {
                    None
                }
            } else if s == 0x6E {
                // MOVD xmm,m32 (66 0F 6E /r)。reg-direct と mod=00/01/10 (SIBなし)、RIP 7B.
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if rm == 4 {
                    None
                } else if md == 1 {
                    Some(4)
                } else if md == 2 || rm == 5 {
                    Some(7)
                } else {
                    Some(3)
                }
            } else if s == 0x6F {
                // MOVDQU xmm,m128 (F3 0F 6F /r) と MOVDQA xmm,m128 RIP (66 0F 6F)。
                // reg-direct と mod=00/01/10、SIB mod=00、RIP (mod=00 rm=101) 7B.
                // F3/66 接頭辞は剥がし済み。16B転送は MOVUPS と等価のため意味論を共有する。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if rm == 4 {
                    // SIB 付き。fourth が SIB バイトである。
                    let t = fourth?;
                    let disp = match md {
                        1 => 1,
                        2 => 4,
                        _ => {
                            if t & 7 == 5 {
                                4
                            } else {
                                0
                            }
                        }
                    };
                    Some(4 + disp)
                } else if md == 1 {
                    Some(4)
                } else if md == 2 || rm == 5 {
                    // mod=10 base+disp32 7B、RIP 7B.
                    Some(7)
                } else {
                    Some(3)
                }
            } else if s == 0x7F {
                // MOVDQU m128,xmm (F3 0F 7F /r) と MOVDQA m128,xmm (66 0F 7F)。
                // reg-direct と mod=00/01/10、SIB mod=00。16B転送は MOVUPS と等価。
                // F3/66 接頭辞は剥がし済み。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if rm == 4 {
                    let t = fourth?;
                    let disp = match md {
                        1 => 1,
                        2 => 4,
                        _ => {
                            if t & 7 == 5 {
                                4
                            } else {
                                0
                            }
                        }
                    };
                    Some(4 + disp)
                } else if md == 1 {
                    Some(4)
                } else if md == 2 || rm == 5 {
                    Some(7)
                } else {
                    Some(3)
                }
            } else if s == 0x2A {
                // CVTSI2SD xmm,m32 (F2 0F 2A /r mod=01 [base+disp8]、4B、SIBなし)。
                // reg-direct (3B) は Cvtsi2sdR64 が使う。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if md == 1 && rm == 4 {
                    // ntpd 0x42cb2f の cvtsi2sdq 0x8(%rsp), %xmm0。SIB+disp8 で 5B。
                    Some(5)
                } else if md == 1 && rm != 4 {
                    Some(4)
                } else if md == 0 && rm == 4 {
                    // ntpd 0x42cb3e の cvtsi2sdq (%rsp), %xmm1。base=5 は disp32。
                    let t = fourth?;
                    if t & 7 == 5 { None } else { Some(4) }
                } else {
                    None
                }
            } else if matches!(
                s,
                0x60 | 0x61
                    | 0x62
                    | 0x64
                    | 0x6C
                    | 0xDB
                    | 0xDF
                    | 0xEF
                    | 0xD7
                    | 0x76
                    | 0x57
                    | 0xFC
                    | 0x2F
            ) {
                // XMM reg-direct のみ（66 接頭辞は剥がし済み）。
                let m = third?;
                if m >> 6 == 3 { Some(3) } else { None }
            } else if s == 0x2C {
                // CVTTSD2SI r,m64。reg-direct 3B、SIB mod=00 は 4B。base=5 は disp32。
                // awk int 0x4a345e の cvttsd2si rax, QWORD PTR [rsp]。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if md == 0 && rm == 4 {
                    let t = fourth?;
                    if t & 7 != 5 { Some(4) } else { None }
                } else {
                    None
                }
            } else if s == 0x5A {
                // CVTSD2SS / CVTSS2SD (F2/F3 0F 5A /r)。reg-direct は 3B。
                // mod=00 で rm が 4/5 以外も 3B。od -tfF 0x4973b5 の cvtss2sd xmm0, [rbx]。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 || (md == 0 && rm != 4 && rm != 5) {
                    Some(3)
                } else {
                    None
                }
            } else if s == 0x51 {
                // SQRTSD xmm,xmm (F2 0F 51 /r reg-direct)。awk sqrt 0x4c1dd9 の sqrtsd xmm0,xmm0。
                let m = third?;
                if m >> 6 == 3 { Some(3) } else { None }
            } else if s == 0x58 {
                // ADDSD xmm,m64 RIP (F2 0F 58 05 + disp32、7B) と reg-direct (3B)、SIB mod=00 (4B、直接番地は disp32 付き 7B)。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if md == 0 && rm == 5 {
                    Some(7)
                } else if rm == 4 && md == 1 {
                    // ADDSD xmm,m64 SIB+disp8。seq 0x499253 の F2 0F 58 44 24 10。0F から 5B.
                    Some(5)
                } else if rm == 4 {
                    let t = fourth?;
                    if md == 0 {
                        if t & 7 == 5 { Some(7) } else { Some(4) }
                    } else {
                        None
                    }
                } else if md == 2 {
                    // ADDSD xmm,m64 [base+disp32]。awk log 0x4c163e の addsd xmm3, [rdx+disp32]。7B.
                    Some(7)
                } else if md == 1 && rm != 4 {
                    // ADDSD xmm,m64 [base+disp8]。ntpd の F2 0F 58 40 10。4B.
                    Some(4)
                } else if md == 0 && rm != 4 && rm != 5 {
                    // ADDSD xmm,m64 [base]。ntpd 0x42c1d3 の F2 0F 58 08。3B.
                    Some(3)
                } else {
                    None
                }
            } else if s == 0x5C {
                // SUBSD xmm,m64 RIP (F2 0F 5C 05 + disp32、7B) と reg-direct (3B)。
                // awk substr 0x4a3cbb の subsd xmm0, [rip+disp32]。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if md == 0 && rm == 5 {
                    Some(7)
                } else if md == 2 && rm != 4 {
                    // SUBSD xmm,m64 [base+disp32]。awk log 0x4c161e の subsd xmm2, [rcx+disp32]。7B.
                    Some(7)
                } else if rm == 4 && md == 2 {
                    // SUBSD xmm,m64 SIB+disp32。ntpd 0x42c207 の F2 0F 5C 94 07 80 00 00 00。8B.
                    Some(8)
                } else if rm == 4 && md == 1 {
                    // SUBSD xmm,m64 SIB+disp8。awk の 2^3 が 0x4c199c で使う subsd xmm0, [rsp+0x10]。5B.
                    Some(5)
                } else if md == 1 && rm != 4 {
                    // SUBSD xmm,m64 [base+disp8]。ntpd 0x42c1ce の F2 0F 5C 40 08。4B.
                    Some(4)
                } else {
                    None
                }
            } else if s == 0x74 || s == 0xEB || s == 0xDA || s == 0xDE || s == 0x54 || s == 0x2E {
                // PCMPEQB/POR/PMINUB/PMAXUB/ANDPD/UCOMISD xmm,m (66 0F 74/EB/DA/DE/54/2E /r)。reg-direct と mod=00/01/10 (SIBなし).
                // POR SIB+disp32 (66 0F EB mod=10 rm=100) は grep 0x43d15b 対応で 8B.
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if rm == 4 {
                    if s == 0xEB && md == 2 { Some(8) } else { None }
                } else if md == 1 {
                    Some(4)
                } else if md == 2 || rm == 5 {
                    Some(7)
                } else {
                    Some(3)
                }
            } else if s == 0x7E {
                // MOVQ r64,xmm (reg-direct) と MOVQ xmm,m64 RIP (mod=00 rm=101)、
                // MOVQ xmm,[base+disp8] (mod=01、4B)。
                // F3/66 接頭辞は剥がし済み。REX.W は dispatch で見る。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if md == 0 && rm == 5 {
                    Some(7)
                } else if md == 1 && rm != 4 {
                    // SIB (rm=100) は未対応。
                    Some(4)
                } else {
                    None
                }
            } else if s == 0x70 {
                // PSHUFD xmm,xmm,imm8 (66 0F 70 /r ib)。reg-direct のみ。
                let m = third?;
                if m >> 6 == 3 { Some(4) } else { None }
            } else if s == 0x73 {
                // PSLLDQ xmm,imm8 (66 0F 73 /7 ib) と PSRLDQ xmm,imm8 (66 0F 73 /3 ib)。
                // reg-direct のみ、reg=111 (/7) または reg=011 (/3)。
                let m = third?;
                let reg = (m >> 3) & 7;
                if m >> 6 == 3 && (reg == 7 || reg == 3) {
                    Some(4)
                } else {
                    None
                }
            } else if s == 0xF8 {
                // PSUBB xmm,xmm (66 0F F8 /r)。reg-direct のみ。
                let m = third?;
                if m >> 6 == 3 { Some(3) } else { None }
            } else if s == 0xD6 {
                // MOVQ m64,xmm (66 0F D6 /r)。mod=00/01/10 (SIBなし) と RIP。reg-direct/SIB は未対応。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 || rm == 4 {
                    None
                } else if md == 1 {
                    Some(4)
                } else if md == 2 || rm == 5 {
                    Some(7)
                } else {
                    Some(3)
                }
            } else if s == 0x16 {
                // MOVHPS xmm,m64 (0F 16 /r)。mod=01 [base+disp8] (4B) のみ。SIBなし。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 1 && rm != 4 { Some(4) } else { None }
            } else if s == 0x12 {
                // MOVLPD xmm,m64 (66 0F 12 /r)。mod=00 [base] (3B) のみ。SIB・RIPなし。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 0 && rm != 4 && rm != 5 {
                    Some(3)
                } else {
                    None
                }
            } else if s == 0x5D {
                // MINSD xmm,xmm (F2 0F 5D /r mod=11、3B)。ping 0x42e6d9 の minsd xmm0, xmm1。
                let m = third?;
                if m >> 6 == 3 { Some(3) } else { None }
            } else if s == 0x5E {
                // DIVSD xmm,m64 RIP (F2 0F 5E 05 + disp32、7B)。dd 0x4928e8 対応。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if md == 0 && rm == 5 {
                    Some(7)
                } else {
                    None
                }
            } else if s == 0x59 {
                // MULSD xmm,m64 RIP (F2 0F 59 05 + disp32、7B) と reg-direct (F2 0F 59 /r mod=11、4B)。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 3 {
                    Some(3)
                } else if md == 1 && rm == 4 {
                    // MULSD xmm,m64 SIB+disp8。seq 0x49924a の F2 0F 59 44 24 08。0F から 5B.
                    Some(5)
                } else if md == 0 && rm == 5 {
                    Some(7)
                } else if md == 0 && rm == 4 {
                    // MULSD xmm,m64 SIB。awk 乗算 0x4a327c の mulsd xmm1, [rsp]。base=5 は disp32。
                    let t = fourth?;
                    if t & 7 != 5 { Some(4) } else { None }
                } else if md == 2 && rm != 4 {
                    // MULSD xmm,m64 [base+disp32]。awk log 0x4c1636 の mulsd xmm2, [rdx+disp32]。7B.
                    Some(7)
                } else {
                    None
                }
            } else if s == 0xC1 {
                // XADD r32,m32 (0F C1 /r)。mod=00 [base] (3B) と RIP (7B)。SIBなし。
                let m = third?;
                let md = m >> 6;
                let rm = m & 7;
                if md == 0 && rm == 5 {
                    Some(7)
                } else if md == 0 && rm != 4 && rm != 5 {
                    Some(3)
                } else {
                    None
                }
            } else if s == 0xA5 || s == 0xAD {
                // SHLD/SHRD r/m32,r32,CL (0F A5/AD /r mod=11)。REX.W で64ビット。
                let m = third?;
                if m >> 6 == 3 { Some(3) } else { None }
            } else if s == 0xAC || s == 0xA4 {
                // SHRD/SHLD r/m32,r32,imm8 (0F AC/A4 /r ib mod=11)。i386 musl 0x80fe4f1。4B.
                let m = third?;
                if m >> 6 == 3 { Some(4) } else { None }
            } else if s == 0xA3 {
                // BT r/m32,r32 (0F A3 /r mod=11)。
                let m = third?;
                if m >> 6 == 3 { Some(3) } else { None }
            } else if s == 0xAB {
                // BTS r/m32,r32 (0F AB /r mod=11)。REX.W で64ビット。
                let m = third?;
                if m >> 6 == 3 { Some(3) } else { None }
            } else if s == 0xBA {
                // BT/BTS r32/r64,imm8 (0F BA /4 ib と /5 ib reg-direct、4B)。REX.W で64ビット。
                // BT m32,imm8 mod=00 [base] (0F BA /4 + ModRM + imm8、4B)。SIB/RIP 除外。
                // BT m32,imm8 SIB mod=01 [base+disp8] (0F BA /4 + ModRM + SIB + disp8 + imm8、6B).
                let m = third?;
                let md = m >> 6;
                let reg = (m >> 3) & 7;
                let rm = m & 7;
                if (md == 3 && (reg == 4 || reg == 5))
                    || (md == 0 && reg == 4 && rm != 4 && rm != 5)
                {
                    Some(4)
                } else if md == 1 && reg == 4 && rm == 4 {
                    Some(6)
                } else if md == 0 && reg == 4 && rm == 4 {
                    // BT m32,imm8 SIB mod=00。tar 0x488fa7 の 41 0F BA 24 24 09。base=5 は disp32。
                    let t = fourth?;
                    if t & 7 == 5 { None } else { Some(5) }
                } else {
                    None
                }
            } else if s == 0x10
                || s == 0x11
                || s == 0x28
                || s == 0x29
                || s == 0xE7
                || s == 0xB6
                || s == 0xB7
                || s == 0xBE
                || s == 0xBF
                || s == 0xAF
                || s == 0xBC
                || s == 0xBD
                || s == 0xB1
            {
                // MOVUPS/MOVNTDQ。ModRM/SIB/disp で長さが決まる。
                // reg-direct は MOVUPS のみ（E7 は無効）。
                let m = third?;
                let (md, rm) = (m >> 6, m & 7);
                if md == 3 {
                    if s == 0xE7 { None } else { Some(3) }
                } else if rm == 4 {
                    // SIB 付き。fourth が SIB バイトである。
                    let t = fourth?;
                    let disp = match md {
                        1 => 1,
                        2 => 4,
                        _ => {
                            if t & 7 == 5 {
                                4
                            } else {
                                0
                            }
                        }
                    };
                    Some(4 + disp)
                } else {
                    Some(
                        3 + match md {
                            1 => 1,
                            2 => 4,
                            _ => {
                                if rm == 5 {
                                    4
                                } else {
                                    0
                                }
                            }
                        },
                    )
                }
            } else if (0x80..=0x8F).contains(&s) {
                // near Jcc (0F 80-8F + disp32)。6バイト。
                Some(6)
            } else if (0xC8..=0xCF).contains(&s) {
                // BSWAP r32/r64 (0F C8+rd)。ModRMなし2B。REX.B/W は dispatch で見る。
                Some(2)
            } else {
                None
            }
        }
        // string 操作（A4/A5/AA/AB）は 1 バイト。繰り返しは実行側で回す。
        0xA4 | 0xA5 | 0xAA | 0xAB => Some(1),
        // 0x63 /r (MOVSXD)。reg-direct 2B、mod=00 base 2B / abs 6B、
        // mod=01 base+disp8 3B、mod=10 base+disp32 6B。
        // SIB 付きは disp で長さが変わる (mod=00 base=101 は disp32 付き 7B)。
        0x63 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if rm == 4 {
                let t = third?;
                let disp = match md {
                    1 => 1,
                    2 => 4,
                    _ => {
                        if t & 7 == 5 {
                            4
                        } else {
                            0
                        }
                    }
                };
                Some(3 + disp)
            } else if md == 1 {
                Some(3)
            } else if md == 2 || rm == 5 {
                Some(6)
            } else {
                Some(2)
            }
        }
        // 0x69 /r id (IMUL r,r/m,imm32)。reg-direct 6B、SIB+disp8 は 8B。
        // mod=00 SIB+imm32 は 7B。base=5 は disp32 が付く。dd 0x4067c3 対応。
        0x69 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(6)
            } else if rm == 4 {
                let t = third?;
                if md == 1 {
                    // mktemp 0x4d85cf の imulq $0x10001, 0x8(%rsp), %rax。
                    Some(8)
                } else if md == 0 && t & 7 != 5 {
                    Some(7)
                } else {
                    None
                }
            } else if md == 1 {
                // IMUL r, [base+disp8], imm32。ifplugd 0x4264b0 の 69 43 04。7B.
                Some(7)
            } else if md == 0 && rm == 5 {
                // IMUL r, [rip+disp32], imm32。nslookup 0x42bb05 の 69 05。10B.
                Some(10)
            } else {
                None
            }
        }
        // 0x6B /r ib (IMUL r,r/m,imm8)。reg-direct 3B、RIP 7B、SIB+disp8 は 5B、
        // [base+disp8]+imm8 は 4B (nmeter 0x44a5eb)。
        0x6B => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(3)
            } else if rm == 4 {
                // mod=01 は SIB+disp8+imm8 (5B)。mod=00 は SIB+imm8 (4B)。base=5 は disp32。
                if md == 1 {
                    Some(5)
                } else if md == 0 {
                    let t = third?;
                    if t & 7 == 5 { None } else { Some(4) }
                } else {
                    None
                }
            } else if md == 0 && rm == 5 {
                Some(7)
            } else if md == 1 {
                Some(4)
            } else if md == 2 && rm != 4 {
                // mod=10 [base+disp32]+imm8 (7B)。i386 iostat 0x808b648 対応。
                Some(7)
            } else {
                None
            }
        }
        // 0x8F /0 (POP m64)。mod=01 [base+disp8] は 3B。vi 0x4ce187 の popq 0x40(%rdi)。
        0x8F => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if reg == 0 && md == 1 && rm != 4 {
                Some(3)
            } else {
                None
            }
        }
        // 0x8E /r (MOV Sreg,r/m16)。mod=11 reg-direct のみ。GS ロードはフラットモデルで no-op。
        0x8E => {
            let s = second?;
            if s >> 6 == 3 { Some(2) } else { None }
        }
        // 0x81 /r id (算術 imm32 群)。
        // has66 (66 81) は imm16 のため 2B 短くなる。
        0x81 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            let sub = if has66 { 2 } else { 0 };
            if md == 3 {
                Some(6 - sub)
            } else if rm == 4 {
                // mod=00 SIB+imm32 (7B)。base=5 は disp32 が付く。awk 0x4a4354 対応。
                // mod=01 は SIB+disp8+imm32 (8B)。bzip2 0x480dcd の addq $0x102, 0x28(%rsp)。
                if has66 {
                    None
                } else if md == 1 {
                    Some(8)
                } else if md == 2 {
                    // SIB+disp32+imm32 (11B)。i386 musl の 81 BC 24 対応。
                    Some(11)
                } else {
                    let t = third?;
                    if md == 0 && t & 7 != 5 { Some(7) } else { None }
                }
            } else {
                Some(
                    2 + match md {
                        1 => 1,
                        2 => 4,
                        _ => {
                            if rm == 5 {
                                4
                            } else {
                                0
                            }
                        }
                    } + 4
                        - sub,
                )
            }
        }
        // 0x83 /r ib (算術 imm8 群)。SIB は mod=01 no_index の /4 AND のみ。
        0x83 => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if md == 3 {
                Some(3)
            } else if rm == 4 {
                if reg == 3 && md == 1 {
                    // SBB m32,imm8 SIB+disp8。fsck 0x4d272f の 83 5C 24 14 FF。5B.
                    return Some(5);
                }
                if reg == 5 && md == 1 {
                    // SUB m32,imm8 SIB+disp8。seq 0x4d0bfa の 83 6C 24 58 1C。5B.
                    return Some(5);
                }
                if reg == 6 && md == 1 {
                    // XOR m64,imm8 SIB+disp8。sort 0x4d3045 の 48 83 74 24 10 07。5B.
                    return Some(5);
                }
                // SIB 付き。mod=01 SIB+disp8+imm8 (5B) の /4 AND と /7 CMP と /1 OR と /0 ADD、
                // mod=00 SIB+imm8 (4B) の /4 AND と /7 CMP、66 mod=00 SIB+imm8 (4B) の /0 ADD のみ。
                let t = third?;
                if md == 2 {
                    // mod=10 SIB+disp32+imm8 (8B)。/7 cmp は true 0x4bed16、/5 sub は i386 ls 0x810e732。
                    Some(8)
                } else if md == 0 && reg == 7 && t & 7 == 5 {
                    // mod=00 base=直接番地 + disp32 + imm8 (8B)。id 0x4c0a78 対応。
                    Some(8)
                } else if (reg == 4 || reg == 7 || reg == 1 || reg == 0 || reg == 2)
                    && (md == 1 || (md == 0 && t & 7 != 5))
                {
                    // mod=01 の base=5 は %rbp。直接番地になるのは mod=00 だけ。
                    // sed 0x4c93bc の 83 7C 35 C8 00 は base=rbp。
                    Some(if md == 1 { 5 } else { 4 })
                } else if has66 && reg == 0 && md == 0 && t & 7 != 5 {
                    Some(4)
                } else {
                    None
                }
            } else {
                Some(
                    2 + match md {
                        1 => 1,
                        2 => 4,
                        _ => {
                            if rm == 5 {
                                4
                            } else {
                                0
                            }
                        }
                    } + 1,
                )
            }
        }
        // C6 /0 (MOV r/m8,imm8)。reg-direct 3B、mod=01 4B、mod=01 SIB+disp8 5B、mod=00 SIB 4B.
        0xC6 => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if reg != 0 {
                return None;
            }
            if md == 3 {
                return Some(3);
            }
            if rm == 4 {
                // SIB 付き。mod=01 SIB+disp8+imm8 (5B)、mod=00 SIB+imm8 (4B)、
                // mod=10 SIB+disp32+imm8 (8B: C6+ModRM+SIB+disp32+imm8).
                if md == 1 {
                    Some(5)
                } else if md == 0 {
                    Some(4)
                } else if md == 2 {
                    Some(8)
                } else {
                    None
                }
            } else if md == 1 {
                Some(4)
            } else if md == 0 && rm != 5 {
                // mod=00 [base],imm8 (3B).
                Some(3)
            } else if md == 0 && rm == 5 {
                // mod=00 RIP [RIP+disp32],imm8 (7B: C6 05 + disp32 + imm8).
                Some(7)
            } else if md == 2 {
                // mod=10 [base+disp32],imm8 (7B).
                Some(7)
            } else {
                None
            }
        }
        // 0x20 /r (AND r/m8,r8)。reg-direct 2B、mod=01 [base+disp8] 3B（SIBなし）。
        // 0x28 /r (SUB r/m8,r8) は reg-direct 2B と、mod=00 SIB (3B、base=5 以外)。dc 0x40abb4。
        0x20 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if md == 1 && rm != 4 {
                // AND m8,r8 [base+disp8]。nologin 0x45a07d の and %al,-0x1(%rdi)。
                Some(3)
            } else {
                None
            }
        }
        0x28 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if rm == 4 && md == 0 {
                let t = third?;
                if t & 7 != 5 { Some(3) } else { None }
            } else {
                None
            }
        }
        0x30 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if rm == 4 && md == 0 {
                let t = third?;
                if t & 7 != 5 { Some(3) } else { None }
            } else {
                None
            }
        }
        // 0x08 /r (OR r/m8,r8)。reg-direct 2B、SIB mod=01 +disp8 4B。sed 0x4a87dd 対応。
        // mod=10 base+disp32 6B。udhcpc 0x44426d 対応。
        0x08 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if rm == 4 && md == 1 {
                Some(4)
            } else if md == 1 {
                // powertop 0x44c15c の orb %al, 0x18(%rbx)。
                Some(3)
            } else if md == 2 && rm != 4 {
                Some(6)
            } else if md == 0 && rm == 5 {
                // OR [rip+disp32], r8。hdparm 0x417721 の or byte [rip+disp32], al。
                Some(6)
            } else {
                None
            }
        }
        // 0x88 /r (MOV r/m8,r8)。mod=00 SIB 直接番地 (base=101) のみ 7B。
        // reg-direct・mod=01/10・SIB index 付きは未対応。
        0x88 | 0x8A | 0x38 | 0x3A => {
            // 88/8A /r (MOV r/m8,r8 / MOV r8,r/m8)、38/3A /r (CMP r/m8,r8 / CMP r8,r/m8)。
            // reg-direct 2B、mod=00 base 2B / abs 6B、mod=01 base+disp8 3B、mod=10 base+disp32 6B。
            // SIB 付きは disp で長さが変わる (mod=00 base=101 は disp32 付き 7B)。
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if rm == 4 {
                let t = third?;
                let disp = match md {
                    1 => 1,
                    2 => 4,
                    _ => {
                        if t & 7 == 5 {
                            4
                        } else {
                            0
                        }
                    }
                };
                Some(3 + disp)
            } else if md == 1 {
                Some(3)
            } else if md == 2 || rm == 5 {
                // mod=10 base+disp32 6B、mod=00 abs disp32 6B.
                Some(6)
            } else {
                Some(2)
            }
        }
        // 0x32 /r (XOR r8,r/m8)。mod=00 [base] 2B のみ。cksum 0x5c7fc7 対応。
        // reg-direct・SIB・RIP は未対応で None.
        0x32 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 0 && rm != 4 && rm != 5 {
                Some(2)
            } else {
                None
            }
        }
        // 0x0A /r (OR r8,r/m8)。reg-direct 2B、SIB mod=01 +disp8 4B、RIP 6B.
        0x0A => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if md == 1 && rm == 4 {
                Some(4)
            } else if md == 1 {
                // OR r8, [base+disp8] (0A /r mod=01、3B)。uudecode 0x49da3e の or sil, [rcx-1]。
                Some(3)
            } else if md == 0 && rm == 5 {
                // OR r8,[RIP+disp32] (0A 05 + disp32)。find 0x5c44a7 対応。
                Some(6)
            } else if md == 2 && rm == 4 {
                // OR r8,m8 SIB+disp32。tar -tf 0x48e5f4 の or al, [rsp+disp32]。7B.
                Some(7)
            } else if md == 2 && rm != 4 {
                // OR r8, [base+disp32] (0A /r mod=10、6B)。i386 showkey 0x810d301 対応。
                Some(6)
            } else {
                None
            }
        }
        // 0xC0 /r ib (シフト r/m8,imm8)。reg-direct 3B のみ。SIB・メモリは未対応。
        0xC0 => {
            let s = second?;
            if s >> 6 == 3 { Some(3) } else { None }
        }
        // 0xD0 /4 (SHL r/m8,1) と /5 (SHR r/m8,1)。
        // reg-direct は 2B。mod=10 のメモリは disp32 で 6B。gzip 0x484b2e の shlb。
        0xD0 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if md == 2 && rm != 4 {
                Some(6)
            } else {
                None
            }
        }
        // 0x84 /r (TEST r/m8,r8)。reg-direct 2B、mod=00 base 2B / abs 6B、
        // mod=01 base+disp8 3B、mod=10 base+disp32 6B。
        // SIB mod=01 は 4B。taskset 0x47c686 の 84 44 24 0c。
        0x84 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if rm == 4 {
                if md == 1 { Some(4) } else { None }
            } else if md == 1 {
                Some(3)
            } else if md == 2 || rm == 5 {
                Some(6)
            } else {
                Some(2)
            }
        }
        // 0xD9 /5 (FLDCW m16)、/7 (FNSTCW m16)。mod=00 base 2B / disp32 6B、
        // mod=01 base+disp8 3B、mod=10 base+disp32 6B。reg-direct・SIB は未対応で None.
        0xD9 => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if reg == 0 && md == 0 && rm == 5 {
                // FLDS [RIP+disp32] (D9 /0)。seq 0x402335 対応。6B.
                return Some(6);
            }
            if reg == 0 && md == 3 {
                // FLD ST(i) (D9 C0+i)。seq 0x4d0867 の D9 C0。
                return Some(2);
            }
            if reg == 5 && md == 3 && rm == 6 {
                // FLDZ (D9 EE)。seq 0x4d097f。
                return Some(2);
            }
            if reg == 1 && md == 3 {
                // FXCH ST(i) (D9 C8+i)。seq 0x4d0981 の D9 C9。
                return Some(2);
            }
            if reg == 7 && md == 1 && rm == 4 {
                // FNSTCW m16 SIB+disp8。seq 0x4d0c17 の D9 7C 24 4E。4B.
                return Some(4);
            }
            if reg == 5 && md == 1 && rm == 4 {
                // FLDCW m16 SIB+disp8。seq 0x4d0c2d の D9 6C 24 4C。4B.
                return Some(4);
            }
            if reg != 5 && reg != 7 {
                return None;
            }
            if md == 3 || rm == 4 {
                // reg-direct の x87 レジスタ操作と SIB は未対応。
                None
            } else if md == 1 {
                Some(3)
            } else if md == 2 || rm == 5 {
                Some(6)
            } else {
                Some(2)
            }
        }
        // DB /0 SIB mod=01 (FILD m32)。seq 0x4018bc の DB 44 24 20。4B.
        0xDB => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if reg == 5 && md == 3 {
                // FUCOMI ST(0), ST(i) (DB E8+i)。seq 0x4d0983 の DB E9。
                return Some(2);
            }
            if reg == 6 && md == 3 {
                // FCOMI ST(0), ST(i) (DB F0+i)。
                return Some(2);
            }
            if reg == 5 && md == 0 && rm == 5 {
                // FLD m80 [RIP+disp32] (DB /5)。dd 0x4d0e58 の DB 2D。6B.
                return Some(6);
            }
            if reg == 5 && md == 0 && rm == 4 {
                // FLD m80 SIB。seq 0x4d74d4 の DB 2C 24。base=5 は disp32。
                let sib = third?;
                if sib & 7 != 5 {
                    return Some(3);
                }
                return None;
            }
            if reg == 5 && md == 1 && rm == 4 {
                // FLD m80 SIB+disp8。seq 0x4d7466 の DB 6C 24 20。4B.
                return Some(4);
            }
            if reg == 5 && md == 2 && rm == 4 {
                // FLD m80 SIB+disp32。seq 0x4d0853 の DB AC 24 80 1D 00 00。7B.
                return Some(7);
            }
            if reg == 7 && md == 1 && rm == 4 {
                // FSTP m80 SIB+disp8。seq 0x4d74d7 の DB 7C 24 20。4B.
                return Some(4);
            }
            if reg == 7 && md == 2 && rm == 4 {
                // FSTP m80 SIB+disp32。seq 0x4d0874 の DB BC 24 80 1D 00 00。7B.
                return Some(7);
            }
            if reg == 7 && md == 0 && rm == 4 {
                // FSTP m80 SIB。seq 0x4d0869 の DB 3C 24。base=5 は disp32。
                let sib = third?;
                if sib & 7 != 5 {
                    return Some(3);
                }
                return None;
            }
            if reg == 7 && md == 0 && rm != 4 && rm != 5 {
                // FSTP m80 [base]。seq 0x4d0725 の DB 3F。
                Some(2)
            } else if reg == 0 && md == 1 && rm == 4 {
                Some(4)
            } else {
                None
            }
        }
        // D8 C0+i (FADD ST(0), ST(i))。reg-direct 2B のみ。seq 0x4d097d の D8 C0。
        // D8 /1 mod=00 rm=5 (FMUL m32 RIP)。seq 0x4d0bf4 の D8 0D。6B.
        0xD8 => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if reg == 1 && md == 0 && rm == 5 {
                return Some(6);
            }
            if md == 3 && reg == 0 { Some(2) } else { None }
        }
        // DE C8+i (FMULP ST(i))。reg-direct 2B のみ。seq 0x4018c7 の DE C9。
        0xDE => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            if md == 3 && (reg == 1 || reg == 5) {
                Some(2)
            } else {
                None
            }
        }
        // DF /5 SIB mod=00 (FILD m64)。seq 0x4018c4 の DF 2C 24。base=5 は disp32。
        0xDF => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if md == 3 && reg == 5 {
                // FUCOMIP ST(0), ST(i) (DF E8+i)。dd 0x4d0ea6 の DF E9。
                return Some(2);
            }
            if reg == 5 && md == 1 && rm == 4 {
                // FILD m64 SIB+disp8。seq 0x4d0c4d の DF 6C 24 30。4B.
                return Some(4);
            }
            if reg == 5 && md == 0 && rm == 4 {
                let sib = third?;
                if sib & 7 != 5 { Some(3) } else { None }
            } else if reg == 7 && md == 1 && rm == 4 {
                // FISTP m64 SIB+disp8。seq 0x4d0c31 の DF 7C 24 30。4B.
                Some(4)
            } else {
                None
            }
        }
        // DD D8+i (FSTP ST(i))。reg-direct 2B のみ。seq 0x4024ee 対応。
        0xDD => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if reg == 0 && md == 0 && rm != 4 && rm != 5 {
                // FLDL [base] (DD /0)。seq 0x4d0723 の DD 00。
                Some(2)
            } else if reg == 0 && md == 0 && rm == 4 {
                // FLD m64 SIB。awk length 0x401b17 の DD 04 24。base=5 は disp32。
                let sib = third?;
                if sib & 7 != 5 { Some(3) } else { None }
            } else if md == 3 && reg == 3 {
                Some(2)
            } else if reg == 3 && md == 1 && rm == 4 {
                // FSTP m64 SIB+disp8。seq 0x4d3169 の DD 5C 24 08。
                Some(4)
            } else {
                None
            }
        }
        // C7 /0 (MOV r/m,imm32 系)。SIB mod=00 は直接番地 (base=101) のみ。
        // has66 (66 C7) は imm16 のため 2B 短くなる。
        0xC7 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            let sub = if has66 { 2 } else { 0 };
            if md == 3 {
                Some(6 - sub)
            } else if rm == 4 {
                // SIB 付き。mod=01 は disp8+imm (8B/6B)、mod=10 は disp32+imm (11B/9B)。
                // mod=00 は SIB base が直接番地 (101) のとき disp32+imm (11B/9B)、
                // それ以外は disp なし+imm (7B/5B)。
                if md == 1 {
                    Some(8 - sub)
                } else if md == 2 {
                    Some(11 - sub)
                } else {
                    let t = third?;
                    if t & 7 == 5 {
                        Some(11 - sub)
                    } else {
                        Some(7 - sub)
                    }
                }
            } else if md == 1 {
                Some(7 - sub)
            } else if md == 2 {
                Some(10 - sub)
            } else {
                // mod=00: rm=5 は disp32+imm (10B/8B)、それ以外は imm のみ (6B/4B)。
                if rm == 5 {
                    Some(10 - sub)
                } else {
                    Some(6 - sub)
                }
            }
        }
        // 80 /r ib (ADD/OR/ADC/SBB/AND/SUB/XOR/CMP r/m8,imm8)。
        // reg-direct: /4 AND と /7 CMP のみ 3B。mod=01: /7 CMP のみ 4B (SIB付きは 5B).
        0x80 => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if md == 3 {
                if reg == 1 || reg == 4 || reg == 6 || reg == 7 {
                    Some(3)
                } else {
                    None
                }
            } else if rm == 4 {
                // SIB 付き。mod=01 SIB+disp8+imm8 (5B) の /7 CMP と /1 ORB と /4 ANDB、
                // mod=00 SIB [base+index*scale] +imm8 (4B) の /0 ADDB と /1 ORB と /6 XORB と /7 CMPB。
                // base=5 は disp32 が付く。sha3sum 0x4b4f20 の addb $-128, (%rdi,%rax,1)。
                // mod=10 SIB+disp32+imm8 (8B) の /7 CMPB (stat 0x429875 対応).
                if md == 1 && (reg == 7 || reg == 6 || reg == 1 || reg == 4 || reg == 0) {
                    Some(5)
                } else if md == 0 && (reg == 0 || reg == 1 || reg == 6 || reg == 7) {
                    let t = third?;
                    if t & 7 != 5 { Some(4) } else { None }
                } else if md == 2 && (reg == 7 || reg == 4) {
                    // /7 CMPB と /4 ANDB。nologin 0x454247 の andb $imm,disp32(%r12)。
                    Some(8)
                } else {
                    None
                }
            } else if md == 1 && reg == 7 {
                // mod=01 [base+disp8],imm8 (4B) の /7 CMPB のみ (SIBなし).
                Some(4)
            } else if md == 1 && reg == 1 {
                // mod=01 [base+disp8],imm8 (4B) の /1 ORB。sed 0x5bde04 対応。
                Some(4)
            } else if md == 1 && reg == 4 {
                // mod=01 [base+disp8],imm8 (4B) の /4 ANDB。grep 0x442d1d 対応。
                Some(4)
            } else if md == 2 && reg == 1 {
                // mod=10 [base+disp32],imm8 (7B) の /1 ORB のみ。
                Some(7)
            } else if md == 2 && reg == 4 {
                // mod=10 [base+disp32],imm8 (7B) の /4 ANDB のみ。
                Some(7)
            } else if md == 2 && reg == 7 {
                // mod=10 [base+disp32],imm8 (7B) の /7 CMPB のみ。
                Some(7)
            } else if md == 2 && reg == 6 {
                // mod=10 [base+disp32],imm8 (7B) の /6 XORB。i386 iostat 0x808b743 対応。
                Some(7)
            } else if md == 0 && rm == 5 && reg == 7 {
                // mod=00 RIP [RIP+disp32],imm8 (7B) の /7 CMPB のみ。
                Some(7)
            } else if md == 0 && reg == 1 && rm != 4 && rm != 5 {
                // mod=00 [base],imm8 (3B) の /1 ORB のみ (SIBなし).
                Some(3)
            } else if md == 0 && reg == 7 && rm != 4 && rm != 5 {
                // mod=00 [base],imm8 (3B) の /7 CMPB のみ (SIBなし).
                Some(3)
            } else if md == 0 && reg == 6 && rm != 4 && rm != 5 {
                // mod=00 [base],imm8 (3B) の /6 XORB。nmeter 0x44a570 の xor BYTE PTR [rax], 0x1。
                Some(3)
            } else {
                None
            }
        }
        // F6 /0 (TEST r/m8,imm8)。reg-direct 3B、RIP 7B、SIB mod01 5B.
        0xF6 => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if reg != 0 {
                if md == 3 && reg == 6 {
                    // DIV r/m8 (F6 /6 mod=11、2B)。lzcat 0x48b6ef の div dl。
                    return Some(2);
                }
                return None;
            }
            if md == 3 {
                Some(3)
            } else if md == 0 && rm == 5 {
                Some(7)
            } else if rm == 4 {
                // SIB 付き。mod=01 SIB+disp8+imm8 (5B) と mod=00 SIB+imm8 (4B) の /0 TEST.
                // mod=00 は base!=101 (non-abs) のみ。abs は disp32付き7Bで未対応。
                if md == 1 {
                    Some(5)
                } else if md == 0 {
                    let t = third?;
                    if t & 7 != 5 { Some(4) } else { None }
                } else if md == 2 {
                    // mod=10 SIB+disp32+imm8 (8B)。ping 0x4c4288 の test BYTE PTR [rsp+disp32], imm8。
                    Some(8)
                } else {
                    None
                }
            } else if md == 1 {
                Some(4)
            } else if md == 0 {
                Some(3)
            } else {
                Some(7)
            }
        }
        // F7 /r (TEST/NOT/NEG/MUL/IMUL/DIV)。reg-direct のみ。
        // /0 TEST は imm32 付きで 6B、/2 NOT・/3 NEG・/4 MUL・/5 IMUL・/6 DIV・/7 IDIV は 2B.
        // 66 F7 /0 mod=00 [base] (TEST m16,imm16) は 66剥離後4B、
        // 66 F7 /0 RIP (TEST m16,imm16) は 66剥離後8B.
        0xF7 => {
            let s = second?;
            if s >> 6 != 3 {
                let md = s >> 6;
                let reg = (s >> 3) & 7;
                let rm = s & 7;
                if has66 && md == 0 && reg == 0 && rm != 4 && rm != 5 {
                    Some(4)
                } else if has66 && md == 1 && reg == 0 && rm != 4 {
                    // TEST m16,imm16 mod=01 [base+disp8] (66剥離後5B)。hexdump 0x5c8822 対応。
                    Some(5)
                } else if has66 && md == 0 && reg == 0 && rm == 5 {
                    Some(8)
                } else if md == 0 && reg == 0 && rm == 5 {
                    // TEST m32,imm32 RIP (F7 05 + disp32 + imm32、10B)。ls 0x4963b6 対応。
                    Some(10)
                } else if md == 0 && reg == 0 && rm != 4 && rm != 5 {
                    // TEST m32,imm32 mod=00 [base] (6B: F7 /0 + ModRM + imm32)。tac 0x5b0ca8 対応。
                    Some(6)
                } else if md == 1 && reg == 0 && rm != 4 {
                    // TEST m32,imm32 mod=01 [base+disp8] (7B)。echo 0x4bfb84 対応。
                    Some(7)
                } else if md == 0 && reg == 0 && rm == 4 {
                    // TEST m32,imm32 SIB mod=00 (F7 /0 + ModRM + SIB + imm32、7B)。i386 ls 0x80d11e0 対応。
                    let t = third?;
                    if t & 7 == 5 { None } else { Some(7) }
                } else if md == 1 && reg == 0 && rm == 4 {
                    // TEST m32,imm32 SIB mod=01 (+SIB+disp8+imm32、8B)。i386 musl 0x80fe3a9 対応。
                    let _ = third?;
                    Some(8)
                } else if md == 1 && reg == 6 && rm != 4 {
                    // DIV r/m32 mod=01 [base+disp8] (3B: F7 /6 + ModRM + disp8).
                    Some(3)
                } else if md == 1 && reg == 6 && rm == 4 {
                    // DIV r/m32 SIB mod=01 [base+index*scale+disp8] (4B: F7 /6 + ModRM + SIB + disp8).
                    let _ = third?;
                    Some(4)
                } else if md == 0 && reg == 6 && rm == 4 {
                    // DIV r/m32 SIB mod=00 (3B)。base=5 は disp32。xxd 0x473876 対応。
                    let t = third?;
                    if t & 7 != 5 { Some(3) } else { None }
                } else if reg != 0 {
                    // NOT/NEG/MUL/IMUL/DIV/IDIV (F7 /2-/7) のメモリ形。ModRM のみで imm は無い。
                    if rm == 4 {
                        let t = third?;
                        if md == 0 && t & 7 == 5 {
                            Some(7)
                        } else {
                            Some(3 + u64::from(md == 1) + u64::from(md == 2) * 4)
                        }
                    } else if md == 0 && rm == 5 {
                        Some(6)
                    } else {
                        Some(2 + u64::from(md == 1) + u64::from(md == 2) * 4)
                    }
                } else {
                    None
                }
            } else {
                let reg = (s >> 3) & 7;
                if reg == 0 {
                    if has66 {
                        // TEST r16,imm16 (66 F7 /0 mod=11、4B)。gunzip 0x48b06a の test r14w, 0x200。
                        Some(4)
                    } else {
                        Some(6)
                    }
                } else if reg == 2 || reg == 3 || reg == 4 || reg == 5 || reg == 6 || reg == 7 {
                    Some(2)
                } else {
                    None
                }
            }
        }
        // 0x22 /r (AND r8,m8)。mod=10 [base+disp32] 6B のみ。
        0x22 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 2 && rm != 4 { Some(6) } else { None }
        }
        // 0x03 /r (ADD)、0x01 /r (ADD)、0x09 /r (OR)、0x0B /r (OR)、0x39 /r (CMP)、0x3B /r (CMP)、0x2B /r (SUB)、
        // 0x33 /r (XOR)、0x23 /r (AND)、0x13 /r (ADC)、0x1B /r (SBB)。
        // reg-direct 2B、mod=00 base 2B / RIP/abs 6B、mod=01 3B、mod=10 6B。
        // SIB は mod=00 直接番地のみ 7B.
        0x03 | 0x01 | 0x09 | 0x0B | 0x39 | 0x3B | 0x2B | 0x33 | 0x23 | 0x13 | 0x1B => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if rm == 4 {
                // SIB 付き。disp の有無は SIB base で決まる。
                let t = third?;
                let disp = match md {
                    1 => 1,
                    2 => 4,
                    _ => {
                        if t & 7 == 5 {
                            4
                        } else {
                            0
                        }
                    }
                };
                Some(3 + disp)
            } else if md == 0 && rm == 5 {
                Some(6)
            } else if md == 0 {
                Some(2)
            } else if md == 1 {
                Some(3)
            } else {
                // mod=10 base+disp32 6B.
                Some(6)
            }
        }
        // 0xFF /r (INC/DEC/CALL/JMP)。/0 INC・/1 DEC・/2 CALL・/4 JMP のみ mod=00/01/10/11 (SIB直接番地含む).
        0xFF => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            if reg == 6 && md == 1 && rm == 4 {
                // PUSH m SIB+disp8。seq 0x4d1a81 の FF 74 24 68。
                return Some(4);
            }
            if reg == 6 && md == 1 && rm != 4 {
                // PUSH m [base+disp8]。vi 0x4ce196 の FF 73 40。
                return Some(3);
            }
            if reg == 6 && md == 0 {
                // PUSH m [base] 2B / SIB 3B / abs disp32 6B。i386 musl の FF 30。
                if rm == 4 {
                    let t = third?;
                    return if t & 7 == 5 { Some(7) } else { Some(3) };
                }
                return if rm == 5 { Some(6) } else { Some(2) };
            }
            if reg == 6 && md == 2 && rm != 4 {
                // PUSH m [base+disp32] 6B。
                return Some(6);
            }
            if reg == 6 && md == 2 && rm == 4 {
                // PUSH m64 SIB+disp32。top 0x44e0d6 の push qword [rsp+0x110]。
                return Some(7);
            }
            if reg != 0 && reg != 1 && reg != 2 && reg != 4 {
                return None;
            }
            if md == 3 {
                Some(2)
            } else if rm == 4 {
                let t = third?;
                if md == 1 {
                    Some(4)
                } else if md == 2 || t & 7 == 5 {
                    // mod=10 SIB+disp32 7B、mod=00 SIB直接番地 7B.
                    Some(7)
                } else {
                    Some(3)
                }
            } else if md == 1 {
                Some(3)
            } else if md == 2 || rm == 5 {
                // mod=10 base+disp32 6B、mod=00 abs disp32 6B.
                Some(6)
            } else {
                Some(2)
            }
        }
        // register-direct と ModRMメモリ (SIBなし) に対応するALU opcode。
        // SIB付き (rm==4) は未対応で None。mod=01は+1、mod=10は+4、mod=00 rm=5は+4。
        0xFE => {
            let s = second?;
            let md = s >> 6;
            let reg = (s >> 3) & 7;
            let rm = s & 7;
            // INC/DEC r8 (FE /0,/1 mod=11)。dc 0x40efa1 の FE CA。
            if md == 3 && (reg == 0 || reg == 1) {
                Some(2)
            } else if md == 0 && reg == 1 && rm != 4 && rm != 5 {
                // DEC m8 [base]。dc 0x40abca の dec byte [rcx]。
                Some(2)
            } else if md == 0 && reg == 0 && rm == 5 {
                // INC m8 [RIP+disp32]。nologin 0x45972a の incb disp32(%rip)。
                Some(6)
            } else {
                None
            }
        }
        0x29 | 0x31 | 0x21 | 0x11 | 0x19 | 0x86 | 0x87 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                return Some(2);
            }
            if rm == 4 {
                // SUB m,r SIB+disp8 (29 /r mod=01)。wc 0x49e1db 対応。
                // mod=01 は SIB の base に依らず disp8 が付く。
                if first == 0x29 && md == 1 {
                    return Some(4);
                }
                // XOR m,r SIB+disp8 (31 /r mod=01)。gunzip 0x48a1c3 の xor DWORD PTR [rsp+disp8], ecx。
                if first == 0x31 && md == 1 {
                    return Some(4);
                }
                // ADC/SBB m,r SIB+disp8 (11/19 /r mod=01)。i386 musl の 64bit 演算（wc 0x80dba0a）。
                if (first == 0x11 || first == 0x19) && md == 1 {
                    return Some(4);
                }
                // ADC m,r SIB+disp32 (11 /r mod=10)。i386 iostat 0x808b68d 対応。7B.
                if first == 0x11 && md == 2 {
                    return Some(7);
                }
                // SUB m,r SIB+disp32 (29 /r mod=10)。i386 deluser 0x804fce9 対応。7B.
                if first == 0x29 && md == 2 {
                    return Some(7);
                }
                // AND m,r SIB+disp8 (21 /r mod=01)。i386 nologin 0x80968e5 対応。4B.
                if first == 0x21 && md == 1 {
                    return Some(4);
                }
                // AND m,r SIB mod=00。bzip2 0x47f93d の 21 0C 94。base=5 は disp32。
                if first == 0x21 && md == 0 {
                    let t = third?;
                    return Some(if t & 7 == 5 { 7 } else { 3 });
                }
                return None;
            }
            Some(
                2 + match md {
                    1 => 1,
                    2 => 4,
                    _ => {
                        if rm == 5 {
                            4
                        } else {
                            0
                        }
                    }
                },
            )
        }
        // 0x85 /r (TEST r,m)。reg-direct 2B、SIB mod=00 3B、SIB mod=00 base=5 +disp32 7B、
        // SIB mod=01 +disp8 4B、SIB mod=10 +disp32 7B、
        // mod=01 base+disp8 3B、mod=10 base+disp32 6B、mod=00 base 2B / abs disp32 6B。
        0x85 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(2)
            } else if rm == 4 {
                if md == 1 {
                    Some(4)
                } else if md == 2 {
                    // SIB+disp32 (85 /r mod=10 rm=100)。grep 0x43d250 対応。
                    Some(7)
                } else {
                    // mod=00 SIB。base=5 は disp32 で 7B。lsattr 0x49f5e5 対応。
                    let t = third?;
                    if t & 7 != 5 { Some(3) } else { Some(7) }
                }
            } else if md == 1 {
                Some(3)
            } else if md == 2 || rm == 5 {
                Some(6)
            } else {
                Some(2)
            }
        }
        // 0xC1 (シフト)。reg-direct は 3B。mod=01 は disp8+imm8 で 4B。
        // bzip2 0x480237 の shll $8, 0x70(%rdi)。
        0xC1 => {
            let s = second?;
            let md = s >> 6;
            let rm = s & 7;
            if md == 3 {
                Some(3)
            } else if md == 1 && rm != 4 {
                Some(4)
            } else {
                None
            }
        }
        // 0xD1 (/n シフト 1) は register-direct のみ 2B。/0 ROL、/1 ROR、/4 SHL、/5 SHR、/7 SAR。
        0xD1 => {
            let s = second?;
            if s >> 6 == 3 { Some(2) } else { None }
        }
        0xD3 => {
            let s = second?;
            if s >> 6 == 3 { Some(2) } else { None }
        }
        0x8B | 0x89 | 0x8D => {
            let s = second?;
            let modrm_mod = s >> 6;
            let modrm_rm = s & 7;
            if modrm_mod == 3 {
                // register-direct。
                Some(2)
            } else if modrm_rm == 4 {
                // SIB 付き。disp の有無は SIB base で決まる。
                let t = third?;
                let disp = match modrm_mod {
                    1 => 1,
                    2 => 4,
                    _ => {
                        if t & 7 == 5 {
                            4
                        } else {
                            0
                        }
                    }
                };
                Some(3 + disp)
            } else {
                let disp = match modrm_mod {
                    1 => 1,
                    2 => 4,
                    _ => {
                        if modrm_rm == 5 {
                            4
                        } else {
                            0
                        }
                    }
                };
                Some(2 + disp)
            }
        }
        _ => None,
    }
}
