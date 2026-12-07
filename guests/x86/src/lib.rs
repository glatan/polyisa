// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86（16 ビット実モード・32 ビット保護モード・64 ビットロングモード）のゲスト ISA。
//!
//! `spec/` の ISADL 記述（`x86min.rs`・`x86map.rs`・`x86cpu.rs`）から生成される
//! デコーダ・モデル表と、CPU 状態（`CpuState`）、命令意味論（`sem`・`sem_ea`）、
//! CPUID 導出（`cpuid`）、専用タイミングモデル（`timing`）を提供する。

#![forbid(unsafe_code)]

pub mod cpuid;
pub mod decode;
pub mod sem;
pub mod sem_ea;
pub mod timing;
pub mod x87_trans;

// 空のモデルから生成した殻。ISADL 記述の追加後に中身が増える。
include!(concat!(env!("OUT_DIR"), "/generated.rs"));

/// x86 の ISA ファミリ名。
pub struct X86;

impl polyisa_guest::GuestIsa for X86 {
    fn family() -> &'static str {
        "x86"
    }
}

/// CPU 状態。`#[repr(C)]` で配置を固定する。
/// レジスタ順は EAX,ECX,EDX,EBX,ESP,EBP,ESI,EDI である。
/// 汎用レジスタは 64 ビットの連続配置（q[8]）で、下位の部分幅アクセスは
/// 同一オフセットへの狭い get/set で表す（上位32ビットは i386 では観測不能）。
#[repr(C)]
#[derive(Clone, Debug)]
pub struct CpuState {
    /// 汎用レジスタ 8本（x86-64 の RAX..RDI の全体）。
    pub q: [u64; 8],
    /// 命令ポインタの下位32ビット（64ビット実行でも上位は不変とする試作）。
    pub eip: u32,
    /// フラグレジスタ（CF bit0、PF bit2、AF bit4、ZF bit6、SF bit7、OF bit11 を使う）。
    pub eflags: u32,
    /// 拡張レジスタ R8-R15（64ビット、x86-64 のみ使う）。
    pub x: [u64; 8],
    /// XMM レジスタ 16本。下位・上位の u64 ずつ置く（x86-64 のみ使う）。
    pub xmm: [[u64; 2]; 16],
    /// x87 制御ワード（FNSTCW/FLDCW で使う。run_image が 0x037F に初期化する）。
    pub fcw: u16,
    /// x87 の TOP。空のスタックは 0 で、FLD は 1 減らしてから書く。
    pub top: u16,
    /// x87 レジスタの指数部。bit15 が符号、bit14:0 がバイアス 16383 の指数。
    pub st_exp: [u16; 8],
    /// x87 の full tag word。物理レジスタ R0-R7 ごとの 2 ビットで、
    /// 00=valid、01=zero、10=special、11=empty。初期値は全 empty の 0xffff。
    pub ftw: u16,
    /// x87 レジスタの仮数。bit63 が整数ビット。
    pub st_sig: [u64; 8],
    /// 最後の non-control x87 命令の命令ポインタ offset。
    pub fip: u64,
    /// 最後の non-control x87 命令の CS selector。
    pub fcs: u16,
    /// 最後の non-control x87 メモリオペランドの offset。
    pub fdp: u64,
    /// 最後の non-control x87 メモリオペランドの selector。
    pub fds: u16,
    /// 最後の non-control x87 命令の opcode 11ビット。
    pub fop: u16,
    /// FS セグメントのベース（TLS）。arch_prctl(ARCH_SET_FS) 相当で設定する。
    /// 実機ではセグメントディスクリプタキャッシュに対応する CPU 状態。
    pub fs_base: u64,
    /// GS セグメントのベース（i386 TLS）。set_thread_area で設定する。
    pub gs_base: u64,
    /// セグメントセレクタ（ES,CS,SS,DS,FS,GS の順）。ユーザモードの
    /// エミュレーションではベースに影響しない観測用の値として扱う。
    pub sregs: [u16; 6],
    /// x87 ステータスワード。C0-C3（bit8,9,10,14）を FCOM 系が更新する。
    /// TOP（bit11-13）は `top` フィールドが正であり、FNSTSW で合成する。
    pub fsw: u16,
    /// CPUID 命令が返すリーフの値。`cpuid::LEAF_IDS` の添え字順に
    /// (EAX,EBX,ECX,EDX) を持つ。実行開始時に `cpuid::derive` の結果を
    /// 書き込む。初期値の 0 は「CPUID 未導出」を表す。
    pub cpuid: [[u32; 4]; 35],
    /// SSE の制御・状態レジスタ（LDMXCSR/STMXCSR が読み書きする）。
    /// 実行開始時に 0x1F80（例外全マスク・RNE）へ初期化する。
    pub mxcsr: u32,
    /// GDTR/IDTR のベースとリミット（LGDT/SGDT 系が読み書きする）。
    /// 保護モードのディスクリプタ機構は持たない観測用の状態。
    pub gdtr_base: u64,
    pub gdtr_limit: u16,
    pub idtr_base: u64,
    pub idtr_limit: u16,
    /// LDTR/TR のセレクタ（SLDT/STR/LLDT/LTR が読み書きする）。
    pub ldtr: u16,
    pub tr: u16,
    /// RDRAND/RDSEED の決定的乱数列の状態（`rand_seed`
    /// パラメータをシードにした splitmix64）。真のエントロピー
    /// 源は持たない。
    pub rand_state: u64,
    /// PKRU（保護キーレジスタ、32 ビット）。RDPKRU/WRPKRU が
    /// 読み書きする。
    pub pkru: u64,
    /// XCR0（拡張機能許可ビットマスク）。XGETBV/XSETBV が
    /// 読み書きする。リセット値は 1（x87 状態のみ必須）。
    pub xcr0: u64,
    /// 拡張状態のうち OS が対応する成分のマスク。Linux の
    /// `arch_prctl(ARCH_GET_XCOMP_SUPP)` が返す値のもとで、
    /// `cpuid::derive` が報告するモデルから導く。実行中は不変。
    pub xcomp_supp: u64,
    /// 拡張状態のうちスレッドに許可済みの成分のマスク。Linux の
    /// `ARCH_GET_XCOMP_PERM`/`ARCH_REQ_XCOMP_PERM` が読み書き
    /// する。動的成分（bit16 以降）は許可時に `xcr0` にも足す。
    pub xcomp_perm: u64,
    /// YMM レジスタの上位 128 ビット。下位は `xmm` と共有する
    /// （XSAVE の YMMH 成分に対応する）。AVX 形の演算だけが使う。
    pub ymm_hi: [[u64; 2]; 16],
    /// ZMM0-15 の上位 256 ビット（bit511:256）。下位は `xmm` +
    /// `ymm_hi` と共有する（XSAVE の ZMM_Hi256 成分に対応）。
    pub zmm_hi: [[u64; 4]; 16],
    /// ZMM16-31 の全体（XSAVE の Hi16_ZMM 成分に対応）。
    /// EVEX でしか到達できない。
    pub zmm16: [[u64; 8]; 16],
    /// マスクレジスタ k0-k7（XSAVE の Opmask 成分に対応）。
    pub kmask: [u64; 8],
    /// APX の拡張 GPR R16-R31（REX2/EVEX.map4 でだけ到達できる。
    /// XSAVE 成分 19 の主体）。
    pub x2: [u64; 16],
    /// AMX のタイルレジスタ tmm0-7（各最大 16 行×64 バイト、
    /// 行は colsb バイトずつ連続配置）。XSAVE の XTILEDATA 成分に対応。
    pub tmm: [[u8; 1024]; 8],
    /// LDTILECFG が読み込んだ 64 バイトのタイル設定。
    /// byte0=palette_id（0 は解放/未設定）、byte1=startRow、
    /// bytes16-47=colsb[16]（u16 LE）、bytes48-63=rows[16]。
    /// XSAVE の XTILECFG 成分に対応する。
    pub tilecfg: [u8; 64],
    /// ACE の Block Scale Register（128 バイト、XSAVE SCALEDATA
    /// 成分）。初期値は全バイト 0x7f（E8M0 の 2^0）。
    pub scaledata: [u8; 128],
    /// IA32_MISC_ENABLE (MSR 0x1a0) のうちエミュレータが観測する値。
    /// bit2 は x87 fopcode compatibility mode。システムモードの
    /// RDMSR/WRMSR が読み書きする。
    pub misc_enable: u64,
}

impl Default for CpuState {
    fn default() -> Self {
        // ほとんどのフィールドは 0 初期化。タイル領域が大きいので
        // derive ではなく手実装にする。
        Self {
            q: Default::default(),
            eip: 0,
            eflags: 0,
            x: Default::default(),
            xmm: Default::default(),
            fcw: 0,
            top: 0,
            st_exp: Default::default(),
            ftw: 0xffff,
            st_sig: Default::default(),
            fip: 0,
            fcs: 0,
            fdp: 0,
            fds: 0,
            fop: 0,
            fs_base: 0,
            gs_base: 0,
            sregs: Default::default(),
            fsw: 0,
            cpuid: [[0; 4]; 35],
            mxcsr: 0,
            gdtr_base: 0,
            gdtr_limit: 0,
            idtr_base: 0,
            idtr_limit: 0,
            ldtr: 0,
            tr: 0,
            rand_state: 0,
            pkru: 0,
            xcr0: 0,
            xcomp_supp: 0,
            xcomp_perm: 0,
            ymm_hi: Default::default(),
            zmm_hi: Default::default(),
            zmm16: Default::default(),
            kmask: Default::default(),
            x2: Default::default(),
            tmm: [[0; 1024]; 8],
            tilecfg: [0; 64],
            scaledata: [0x7f; 128],
            misc_enable: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use polyisa_guest::GuestIsa;

    #[test]
    fn family_name() {
        assert_eq!(X86::family(), "x86");
    }

    #[test]
    fn state_layout_pinned() {
        assert_eq!(core::mem::offset_of!(CpuState, q), 0);
        assert_eq!(core::mem::offset_of!(CpuState, eip), 8 * 8);
        assert_eq!(core::mem::offset_of!(CpuState, eflags), 8 * 8 + 4);
        assert_eq!(core::mem::offset_of!(CpuState, x), 8 * 8 + 4 + 4);
        assert_eq!(core::mem::offset_of!(CpuState, xmm), 8 * 8 + 4 + 4 + 8 * 8);
        assert_eq!(
            core::mem::offset_of!(CpuState, fcw),
            8 * 8 + 4 + 4 + 8 * 8 + 16 * 16
        );
        assert_eq!(core::mem::offset_of!(CpuState, top), 394);
        assert_eq!(core::mem::offset_of!(CpuState, st_exp), 396);
        assert_eq!(core::mem::offset_of!(CpuState, st_sig), 416);
        assert_eq!(core::mem::offset_of!(CpuState, fs_base), 512);
        assert_eq!(core::mem::offset_of!(CpuState, gs_base), 520);
        // mxcsr（sregs 12 + fsw 2 + cpuid 544 を
        // gs_base 以降に足した位置）。
        assert_eq!(core::mem::offset_of!(CpuState, mxcsr), 1104);
        // xcr0 は末尾（rand_state・pkru の後）。
        assert_eq!(core::mem::offset_of!(CpuState, xcr0), 1160);
        assert_eq!(core::mem::offset_of!(CpuState, xcomp_supp), 1168);
        assert_eq!(core::mem::offset_of!(CpuState, xcomp_perm), 1176);
        assert_eq!(core::mem::offset_of!(CpuState, ymm_hi), 1184);
        assert_eq!(core::mem::offset_of!(CpuState, zmm_hi), 1440);
        assert_eq!(core::mem::offset_of!(CpuState, zmm16), 1952);
        assert_eq!(core::mem::offset_of!(CpuState, kmask), 2976);
        assert_eq!(core::mem::offset_of!(CpuState, x2), 3040);
        assert_eq!(core::mem::offset_of!(CpuState, tmm), 3168);
        assert_eq!(core::mem::offset_of!(CpuState, tilecfg), 3168 + 8 * 1024);
        assert_eq!(core::mem::offset_of!(CpuState, misc_enable), 11552);
        assert_eq!(core::mem::size_of::<CpuState>(), 11560);
    }

    #[test]
    fn insn_count() {
        // 段階4の x86 最小 853 件にオペコード表の記述を足した件数。
        assert_eq!(INSNS.len(), 2946);
    }

    #[test]
    fn decode_spot_checks() {
        // 命令語はビット配置から手で組み立てる。Ref: SPEC-X86-INTEL-SDM。
        assert_eq!(decode(0x90, 8), Some(Insn::Nop));
        assert_eq!(decode(0xF4, 8), Some(Insn::EnHlt));
        assert_eq!(decode(0xFC, 8), Some(Insn::EnCld));
        assert_eq!(decode(0xFD, 8), Some(Insn::EnStd));
        assert_eq!(decode(0x98, 8), Some(Insn::EnCwde));
        // CDQ/CQO (0x99)。od 0x5acde6 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x99, 8), Some(Insn::EnCdq));
        assert_eq!(decode(0x99, 16), None);
        assert_eq!(decode(0x40, 8), Some(Insn::IncEax));
        assert_eq!(decode(0x41, 8), Some(Insn::IncEcx));
        assert_eq!(decode(0x42, 8), Some(Insn::IncEdx));
        assert_eq!(decode(0x43, 8), Some(Insn::IncEbx));
        assert_eq!(decode(0x44, 8), Some(Insn::IncEsp));
        assert_eq!(decode(0x45, 8), Some(Insn::IncEbp));
        assert_eq!(decode(0x46, 8), Some(Insn::IncEsi));
        assert_eq!(decode(0x47, 8), Some(Insn::IncEdi));
        assert_eq!(decode(0x48, 8), Some(Insn::DecEax));
        assert_eq!(decode(0x49, 8), Some(Insn::DecEcx));
        assert_eq!(decode(0x4A, 8), Some(Insn::DecEdx));
        assert_eq!(decode(0x4B, 8), Some(Insn::DecEbx));
        assert_eq!(decode(0x4C, 8), Some(Insn::DecEsp));
        assert_eq!(decode(0x4D, 8), Some(Insn::DecEbp));
        assert_eq!(decode(0x4E, 8), Some(Insn::DecEsi));
        assert_eq!(decode(0x4F, 8), Some(Insn::DecEdi));
        // 40ビット：opcode + imm32（下位32ビットは don't care）。
        // 試作の word 組立は opcode 上位詰めであり実メモリLE像と逆。fetch結合時に直す。
        assert_eq!(decode(0x05_0000_0001, 40), Some(Insn::AddEax));
        assert_eq!(decode(0x05_ffff_ffff, 40), Some(Insn::AddEax));
        assert_eq!(decode(0xB8_1234_5678, 40), Some(Insn::MovR32Imm));
        assert_eq!(decode(0xBB_1234_5678, 40), Some(Insn::MovR32Imm));
        assert_eq!(decode(0xB8_1234_5678, 32), None);
        // 16ビット：opcode + disp8。
        assert_eq!(decode(0xEBFE, 16), Some(Insn::Jmp8));
        assert_eq!(decode(0xEB00, 16), Some(Insn::Jmp8));
        // 16ビット2バイトオペコード：SYSCALL (0F 05)、CPUID (0F A2)。
        assert_eq!(decode(0x0F05, 16), Some(Insn::EnSyscall));
        assert_eq!(decode(0x0FA2, 16), Some(Insn::EnCpuid));
        // BSWAP r32/r64 (0F C8+rd)。ls -l 0x429c02 対応。REX 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FC9, 16), Some(Insn::Bswap));
        assert_eq!(decode(0x0FC8, 16), Some(Insn::Bswap));
        assert_eq!(decode(0x0FCF, 16), Some(Insn::Bswap));
        // ModRM register-direct 全組合せ：ADD (01 /r dst=rm)、MOV (8B /r dst=reg)、
        // CMP (39)、AND (21)、OR (09)、SUB (29)、XOR (31)、MOV store (89 /r dst=rm)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x01C8, 16), Some(Insn::AddRm32));
        assert_eq!(decode(0x01D8, 16), Some(Insn::AddRm32));
        assert_eq!(decode(0x01C3, 16), Some(Insn::AddRm32));
        assert_eq!(decode(0x8BC1, 16), Some(Insn::MovRm32));
        assert_eq!(decode(0x8BD8, 16), Some(Insn::MovRm32));
        // ModRM の mod=00 (メモリ) は register-direct とは一致しない。
        assert_eq!(decode(0x0108, 16), Some(Insn::AddM32R32Memnd));
        assert_eq!(decode(0x8B08, 16), Some(Insn::MovEaxMemnd));
        // スタック操作とコール/リターン：PUSH EAX (50)、POP EAX (58)、PUSH EBP (55)、
        // POP EBP (5D)、CALL rel32 (E8+imm32)、RET (C3)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xE8_0000_0010, 40), Some(Insn::CallRel32));
        assert_eq!(decode(0xC3, 8), Some(Insn::EnRet));
        // 比較・条件分岐：CMP EAX,imm32 (3D)、TEST EAX,EAX (85 C0)、JE (74)、JNE (75)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x3D_0000_0001, 40), Some(Insn::CmpEax));
        assert_eq!(decode(0x85C0, 16), Some(Insn::TestRm32));
        assert_eq!(decode(0x852C9DB0A54E00, 56), Some(Insn::TestRSibabs));
        // TEST r/m32,r32 mod=00 [base] (85 /r)。find 0x5d17f7 対応。
        // 85 07 は TEST EAX,(RDI).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x8507, 16), Some(Insn::TestRm32Memnd));
        assert_eq!(decode(0x8507, 8), None);
        assert_eq!(decode(0x7400, 16), Some(Insn::Je));
        assert_eq!(decode(0x75FE, 16), Some(Insn::Jne));
        // 符号なし条件分岐：JB (72)、JAE (73)、JBE (76)、JA (77)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x7200, 16), Some(Insn::Jb));
        assert_eq!(decode(0x7300, 16), Some(Insn::Jae));
        assert_eq!(decode(0x7600, 16), Some(Insn::Jbe));
        assert_eq!(decode(0x7700, 16), Some(Insn::Ja));
        // 符号付き条件分岐：JL (7C)、JGE (7D)、JLE (7E)、JG (7F)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x7C00, 16), Some(Insn::Jl));
        assert_eq!(decode(0x7DFE, 16), Some(Insn::Jge));
        assert_eq!(decode(0x7E00, 16), Some(Insn::Jle));
        assert_eq!(decode(0x7FFE, 16), Some(Insn::Jg));
        assert_eq!(decode(0x7800, 16), Some(Insn::Js));
        assert_eq!(decode(0x7C00, 8), None);
        // C7 /0 (MOV r/m,imm32)：REX は剥がしてあるため Insn を共有する。
        // 64ビット切り替えは dispatch が REX.W で行う。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0000_C7C0_1234_5678, 48), Some(Insn::MovRmImm));
        assert_eq!(decode(0x0000_C7C1_1234_5678, 48), Some(Insn::MovRmImm));
        assert_eq!(decode(0x0000_C700_1234_5678, 48), Some(Insn::MovRmImmMemnd));
        // 83 /r (算術 imm8 群)：/0 ADD、/1 OR、/2 ADC、/3 SBB、
        // /4 AND、/5 SUB、/6 XOR、/7 CMP。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0083_C0F0, 24), Some(Insn::AddRmImm8));
        assert_eq!(decode(0x0083_C9F0, 24), Some(Insn::OrRmImm8));
        assert_eq!(decode(0x0083_D0F0, 24), Some(Insn::AdcRmImm8));
        assert_eq!(decode(0x0083_D9F0, 24), Some(Insn::SbbRmImm8));
        assert_eq!(decode(0x0083_E4F0, 24), Some(Insn::AndRmImm8));
        assert_eq!(decode(0x0083_E0F0, 24), Some(Insn::AndRmImm8));
        assert_eq!(decode(0x0083_E9F0, 24), Some(Insn::SubRmImm8));
        assert_eq!(decode(0x0083_F1F0, 24), Some(Insn::XorRmImm8));
        assert_eq!(decode(0x0083_F9F0, 24), Some(Insn::CmpRmImm8));
        // SUB r/m32,imm8 (29 /5)。64ビット版も同じ語形で REX.W を付ける。
        assert_eq!(decode(0x0083_EB00, 24), Some(Insn::SubRmImm8));
        // SUB r/m32,imm32 (81 /5)。64ビット版は REX.W を付ける。
        assert_eq!(decode(0x81EB_0000_0000, 48), Some(Insn::SubRm32Imm));
        assert_eq!(decode(0x81E8_0000_0000, 48), Some(Insn::SubRm32Imm));
        // mod=01 m8 形：CMP [EBX+disp8],imm8 (83 7B ..) と reg 任意形。
        assert_eq!(decode(0x837B_1000, 32), Some(Insn::CmpRmImm8m8));
        assert_eq!(decode(0x8379_1000, 32), Some(Insn::CmpRmImm8m8));
        assert_eq!(decode(0x837C_1000, 32), None);
        assert_eq!(decode(0x0083_00F0, 24), Some(Insn::AddRmImm8Memnd));
        // string 操作（F3 接頭辞は実行側で剥がす）。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xA4, 8), Some(Insn::Movsb));
        assert_eq!(decode(0xA5, 8), Some(Insn::Movsd));
        assert_eq!(decode(0xAA, 8), Some(Insn::Stosb));
        assert_eq!(decode(0xAB, 8), Some(Insn::Stosd));
        assert_eq!(decode(0xA4, 16), None);
        // ENDBR64 (F3 0F 1E FA)：F3 接頭辞は実行側で剥がす。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F1EFA, 24), Some(Insn::Endbr64));
        // RDSSPQ は CET-SS の命令。cet_ss 無しでは解読しない
        // （既定モデルは cet_ss を含む）。
        assert_eq!(
            decode_model_ex(0x0F1EC8, 24, true, DEFAULT_FEATS & !FEAT_CET_SS),
            None
        );
        assert_eq!(decode(0x0F1EC8, 24), Some(Insn::Rdsspq));
        // NOP r/m (0F 1F /0)：F3/0x66 接頭辞は実行側で剥がす。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F1F00, 24), Some(Insn::Nopl));
        // MOVSXD r,r/m32 (63 /r)。REX.W で 64ビット符号拡張。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x63C6, 16), Some(Insn::Movsxd));
        assert_eq!(decode(0x6300, 16), Some(Insn::MovsxdMemnd));
        // XMM 最小セット（66 接頭辞は実行側で剥がす）。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F6EC6, 24), Some(Insn::MovdXmm));
        assert_eq!(decode(0x0F6E00, 24), None);
        assert_eq!(decode(0x0F60C0, 24), Some(Insn::Punpcklbw));
        assert_eq!(decode(0x0F61C0, 24), Some(Insn::Punpcklwd));
        assert_eq!(decode(0x0F70C000, 32), Some(Insn::Pshufd));
        assert_eq!(decode(0x0F7EC6, 24), Some(Insn::MovqR64Xmm));
        assert_eq!(decode(0x0F10C0, 24), Some(Insn::MovupsLoadXmm));
        assert_eq!(decode(0x0F1107, 24), Some(Insn::MovupsStoreMemnd));
        assert_eq!(decode(0x0F114418F0, 40), Some(Insn::MovupsStoreSibd));
        assert_eq!(decode(0x0F1007, 24), Some(Insn::MovupsLoadMemnd));
        assert_eq!(decode(0x0F104310, 32), Some(Insn::MovupsLoadMem8));
        assert_eq!(decode(0x0F114310, 32), Some(Insn::MovupsStoreMem8));
        assert_eq!(decode(0x0F108368040000, 56), Some(Insn::MovupsLoadMem32));
        assert_eq!(decode(0x0F118368040000, 56), Some(Insn::MovupsStoreMem32));
        assert_eq!(decode(0x0F100433, 32), Some(Insn::MovupsLoadSib));
        assert_eq!(decode(0x0F110433, 32), Some(Insn::MovupsStoreSib));
        assert_eq!(decode(0x0F10443310, 40), Some(Insn::MovupsLoadSibd));
        // MOVAPS xmm, [SIB+disp8] (0F 28)。diff -q 0x4a55eb の 0F 28 44 24 50。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F28442450, 40), Some(Insn::MovapsLoadSibd));
        assert_eq!(decode(0x0F2907, 24), Some(Insn::MovapsStoreMemnd));
        assert_eq!(decode(0x0F294310, 32), Some(Insn::MovapsStoreMem8));
        assert_eq!(decode(0x0FE707, 24), Some(Insn::MovntdqStoreMemnd));
        assert_eq!(decode(0x0FE74310, 32), Some(Insn::MovntdqStoreMem8));
        assert_eq!(decode(0x0F1F0400, 32), Some(Insn::NoplSib));
        assert_eq!(decode(0x0F1F440000, 40), Some(Insn::NoplSibd));
        assert_eq!(decode(0x0F1F840000000000, 64), Some(Insn::NoplSibd32));
        assert_eq!(decode(0x0F100578563412, 56), Some(Insn::MovupsLoadRip));
        assert_eq!(decode(0x0F110578563412, 56), Some(Insn::MovupsStoreRip));
        // near Jcc (0F 80-8F + disp32)。6バイト。
        assert_eq!(decode(0x0F8200000000, 48), Some(Insn::JbRel32));
        assert_eq!(decode(0x0F8700000000, 48), Some(Insn::JaRel32));
        assert_eq!(decode(0x0F8400000000, 48), Some(Insn::JeRel32));
        assert_eq!(decode(0x0F8500000000, 48), Some(Insn::JneRel32));
        assert_eq!(decode(0x0F8000000000, 48), Some(Insn::JoRel32));
        assert_eq!(decode(0x0F8F00000000, 48), Some(Insn::JgRel32));
        // SUB r/m,imm32 (81 /5)。64ビット版は REX.W を付ける。
        assert_eq!(decode(0x81EB00000000, 48), Some(Insn::SubRm32Imm));
        // CMP r/m,imm32 (81 /7)。
        assert_eq!(decode(0x81FB00000000, 48), Some(Insn::CmpRm32Imm));
        // CMP m32,imm32 mod=01 [base+disp8] (81 /7)。81 7D 08 + imm32.
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x817D0800000000, 56), Some(Insn::CmpRm32ImmMem8));
        assert_eq!(decode(0x817D0800000000, 48), None);
        // CMP m32,imm32 mod=10 [base+disp32] (81 /7)。ls -l 0x429bda 対応。
        // 81 BD 00 FF FF FF 54 5A 69 66 は [RBP-0x100]==0x66695A54 比較。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(
            decode(0x81BD00FFFFFF545A6966, 80),
            Some(Insn::CmpRm32ImmMem32)
        );
        assert_eq!(decode(0x81BD00FFFFFF545A6966, 64), None);
        // ADD/OR/ADC/SBB/AND/XOR r/m,imm32 (81 /0-6)。64ビット版は REX.W を付ける。
        assert_eq!(decode(0x81C300000000, 48), Some(Insn::AddRm32Imm));
        assert_eq!(decode(0x4881C300000000, 56), Some(Insn::AddRm64Imm));
        assert_eq!(decode(0x81C900000000, 48), Some(Insn::OrRm32Imm));
        assert_eq!(decode(0x81D200000000, 48), Some(Insn::AdcRm32Imm));
        assert_eq!(decode(0x81DB00000000, 48), Some(Insn::SbbRm32Imm));
        assert_eq!(decode(0x81E400000000, 48), Some(Insn::AndRm32Imm));
        assert_eq!(decode(0x81F100000000, 48), Some(Insn::XorRm32Imm));
        assert_eq!(
            decode(0xC78405A0FBFFFF00000000, 88),
            Some(Insn::MovRmImmSibd32)
        );
        assert_eq!(
            decode(0x0F11841590FBFFFF, 64),
            Some(Insn::MovupsStoreSibd32)
        );
        assert_eq!(
            decode(0x0F29841590FBFFFF, 64),
            Some(Insn::MovapsStoreSibd32)
        );
        assert_eq!(decode(0x0FB70500000000, 56), Some(Insn::MovzxR32M16Rip));
        assert_eq!(decode(0x0FB60576641700, 56), Some(Insn::MovzxR32M8Rip));
        // MOVZX r32, m8 mod=00 [rdi] (0F B6 /r)。udhcpc6 0x400890 の 0F B6 17。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FB617, 24), Some(Insn::MovzxR32M8Memnd));
        assert_eq!(decode(0x0FB6F6, 24), Some(Insn::MovzxR32R8));
        assert_eq!(decode(0x0FB69500F0FFFF, 56), Some(Insn::MovzxR32M8Mem32));
        assert_eq!(decode(0x0FB60406, 32), Some(Insn::MovzxR32M8Sib));
        assert_eq!(decode(0x0FBE0424, 32), Some(Insn::MovsxR32M8Sib));
        assert_eq!(decode(0x0F6F0C0E, 32), Some(Insn::MovdquLoadSib));
        assert_eq!(decode(0x8875BF, 24), Some(Insn::MovM8R8Mem8));
        assert_eq!(decode(0x394F08, 24), Some(Insn::CmpRmMem8));
        assert_eq!(decode(0x390B, 16), Some(Insn::CmpRmMemnd));
        assert_eq!(decode(0x81C900000000, 48), Some(Insn::OrRm32Imm));
        assert_eq!(decode(0x81D200000000, 48), Some(Insn::AdcRm32Imm));
        assert_eq!(decode(0x81DB00000000, 48), Some(Insn::SbbRm32Imm));
        assert_eq!(decode(0x81E400000000, 48), Some(Insn::AndRm32Imm));
        assert_eq!(decode(0x81F100000000, 48), Some(Insn::XorRm32Imm));
        assert_eq!(decode(0x810D0000000000000000, 80), Some(Insn::OrRm32Rip));
        assert_eq!(decode(0x8125D9D11F00F3FE3FFC, 80), Some(Insn::AndRm32Rip));
        assert_eq!(decode(0x81050000000000000000, 80), Some(Insn::AddRm32Rip));
        assert_eq!(decode(0xC7050000000004000000, 80), Some(Insn::MovRmImmRip));
        assert_eq!(decode(0x807C386800, 40), Some(Insn::CmpRm8ImmSibd));
        // ANDB SIB+disp8 (80 /4 mod=01)。grep 0x434710 対応。
        // 80 64 0F 3A F3 は [RDI+RCX+0x3A]&=0xF3.
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x80640F3AF3, 40), Some(Insn::AndRm8ImmSibd));
        assert_eq!(decode(0x80640F3AF3, 32), None);
        // CMPB SIB+disp32 (80 /7 mod=10)。stat 0x429875 対応。
        // 80 BC 05 F0 FE FF FF 00 は [RBP+RAX-0x110]==0x00 比較。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x80BC05F0FEFFFF00, 64), Some(Insn::CmpRm8ImmSibd32));
        assert_eq!(decode(0x80BC05F0FEFFFF00, 56), None);
        assert_eq!(decode(0x807F6900, 32), Some(Insn::CmpRm8ImmMem8));
        assert_eq!(decode(0xC6476801, 32), Some(Insn::MovRm8ImmMem8));
        assert_eq!(decode(0x808B5603000080, 56), Some(Insn::OrRm8ImmMem32));
        assert_eq!(decode(0x80F908, 24), Some(Insn::CmpRm8Imm));
        assert_eq!(decode(0xBCFFFFFFFFFFFFFFFF, 72), Some(Insn::MovR64Imm64));
        assert_eq!(decode(0xC785000000000000, 64), Some(Insn::MovRm16ImmM32));
        // MOVW SIB+disp8 (66 C7 /0 SIB mod=01)。stat 0x5af402 対応。
        // 66 C7 44 24 11 53 00 は [RSP+0x11]=0x53。66 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xC74424115300, 48), Some(Insn::MovRm16ImmSibd));
        assert_eq!(decode(0xC74424115300, 40), None);
        // MOVW SIB (66 C7 /0 SIB mod=00)。hexdump 0x5c82dd 対応。
        // 66 C7 04 24 6C 6C は [R12]=0x6C6C。66 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xC704246C6C, 40), Some(Insn::MovRm16ImmSib));
        assert_eq!(decode(0xC704246C6C, 32), None);
        // MOVW [base+disp8],imm16 (66 C7 /0 mod=01)。hexdump 0x5c84f9 対応。
        // 66 C7 43 5C 01 01 は [RBX+0x5C]=0x0101。66 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xC7435C0101, 40), Some(Insn::MovRm16ImmMem8));
        assert_eq!(decode(0xC7435C0101, 32), None);
        // MOVW [RIP+disp32],imm16 (66 C7 05 + disp32 + imm16)。od 0x5ac863 対応。
        // 66 C7 05 54 60 0C 00 01 00 は [RIP+0xC6054]=1。66 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xC70554600C000100, 64), Some(Insn::MovRm16ImmRip));
        assert_eq!(decode(0xC70554600C000100, 56), None);
        assert_eq!(decode(0xF6C110, 24), Some(Insn::TestRm8Imm));
        assert_eq!(decode(0xF6F2, 16), Some(Insn::DivRm8));
        assert_eq!(decode(0xA801, 16), Some(Insn::TestAlImm));
        assert_eq!(decode(0xF6050000000002, 56), Some(Insn::TestM8ImmRip));
        assert_eq!(decode(0xF6430402, 32), Some(Insn::TestM8ImmMem8));
        assert_eq!(decode(0xF644240180, 40), Some(Insn::TestM8ImmSibd));
        assert_eq!(decode(0xF684241000000001, 64), Some(Insn::TestM8ImmSibd32));
        // TEST m8,SIB mod=00 (F6 /0 SIB)。ls -l 0x40e342 対応。41 F6 04 24 04 は REX.B 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xF6042404, 32), Some(Insn::TestM8ImmSib));
        assert_eq!(decode(0xF6042404, 24), None);
        assert_eq!(decode(0x803D41DB190000, 56), Some(Insn::CmpRm8ImmRip));
        assert_eq!(decode(0x80A3550300007F, 56), Some(Insn::AndRm8ImmMem32));
        // ANDB m8,imm8 mod=01 [base+disp8] (80 /4)。grep 0x442d1d 対応。
        // 80 67 38 90 は ANDB $0x90,0x38(%rdi).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x80673890, 32), Some(Insn::AndRm8ImmMem8));
        assert_eq!(decode(0x80673890, 24), None);
        // ORB m8,imm8 mod=01 [base+disp8] (80 /1)。sed 0x5bde04 対応。
        // 80 4B 44 02 は ORB $0x02,0x44(%rbx).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x804B4402, 32), Some(Insn::OrRm8ImmMem8));
        assert_eq!(decode(0x804B4402, 24), None);
        assert_eq!(decode(0x836F0401, 32), Some(Insn::SubRmImm8Mem8));
        assert_eq!(decode(0x83770401, 32), Some(Insn::XorRmImm8Mem8));
        assert_eq!(decode(0x83480801, 32), Some(Insn::OrRmImm8Mem8));
        assert_eq!(decode(0xFF5710, 24), Some(Insn::CallRMem8));
        assert_eq!(decode(0xC605B188260001, 56), Some(Insn::MovRm8ImmRip));
        assert_eq!(decode(0x338CC198000000, 56), Some(Insn::XorRSibd32));
        assert_eq!(decode(0x0FD68990000000, 56), Some(Insn::MovqM64XmmMem32));
        assert_eq!(decode(0x0FB71441, 32), Some(Insn::MovzxR32M16Sib));
        assert_eq!(decode(0x832000, 24), Some(Insn::AndRmImm8Memnd));
        assert_eq!(decode(0xFFD0, 16), Some(Insn::CallRRm));
        assert_eq!(decode(0xB501, 16), Some(Insn::MovR8Imm));
        assert_eq!(decode(0x0F73FA08, 32), Some(Insn::Pslldq));
        assert_eq!(decode(0x0F73D80D, 32), Some(Insn::Psrldq));
        assert_eq!(decode(0x0FF8D0, 24), Some(Insn::Psubb));
        assert_eq!(decode(0x385407FF, 32), Some(Insn::CmpM8R8Sibd));
        assert_eq!(decode(0xFFC0, 16), Some(Insn::IncRm));
        assert_eq!(decode(0x8A1406, 24), Some(Insn::MovR8M8Sib));
        assert_eq!(decode(0x92, 8), Some(Insn::XchgRdxAx));
        // XCHG CH, CL (86 E9)。base64 0x4bd97a。
        assert_eq!(decode(0x86E9, 16), Some(Insn::XchgR8));
        // DEC DL (FE CA)。dc 0x40efa1。
        assert_eq!(decode(0xFECA, 16), Some(Insn::DecR8));
        assert_eq!(decode(0xFE09, 16), Some(Insn::DecM8Memnd));
        assert_eq!(decode(0xFEC2, 16), Some(Insn::IncR8));
        assert_eq!(decode(0x803F2D, 24), Some(Insn::CmpRm8ImmMemnd));
        assert_eq!(decode(0x6AFD, 16), Some(Insn::PushImm8));
        assert_eq!(decode(0xFF9578FFFFFF, 48), Some(Insn::CallRMem32));
        // FF 14 E5 40 15 4E 00: CALL [disp32+index*8]。true 0x403f86 対応。
        // Ref: SPEC-X86-INTEL-SDM.
        assert_eq!(decode(0xFF14E540154E00, 56), Some(Insn::CallRSibabs));
        assert_eq!(decode(0xFF14E540154E00, 24), None);
        assert_eq!(decode(0xFF14F7, 24), Some(Insn::CallRSib));
        // 0F B7 BC 2D C0 A2 4D 00: MOVZX r32,m16 SIB+disp32。echo 0x4c05ba 対応。
        // Ref: SPEC-X86-INTEL-SDM.
        assert_eq!(
            decode(0x0FB7BC2DC0A24D00, 64),
            Some(Insn::MovzxR32M16Sibd32)
        );
        assert_eq!(decode(0x0FB7BC2DC0A24D00, 56), None);
        // FF 85 98 FA FF FF: INC m32 [base+disp32]。uname 0x4b3c4a 対応。
        assert_eq!(decode(0xFF8598FAFFFF, 48), Some(Insn::IncRmMem32));
        // 0F BE 82 A0 A2 4D 00: MOVSX r32,m8 [base+disp32]。echo 0x4c00d6 対応。
        // Ref: SPEC-X86-INTEL-SDM.
        assert_eq!(decode(0x0FBE82A0A24D00, 56), Some(Insn::MovsxR32M8Mem32));
        assert_eq!(decode(0x0FBE82A0A24D00, 48), None);
        // FF 24 F5 28 91 4E 00: JMP [disp32+index*8]。uname 0x4d05e8 対応。
        assert_eq!(decode(0xFF24F528914E00, 56), Some(Insn::JmpRSibabs));
        // 01 14 ED 90 25 71 00: ADD m32,r32 [disp32+index*8]。echo 0x4c08d1 対応。
        // Ref: SPEC-X86-INTEL-SDM.
        assert_eq!(decode(0x0114ED90257100, 56), Some(Insn::AddM32R32Sibabs));
        // ADD m,r SIB mod=00。sort 0x4d2c0d の 01 3C E3。base=5 は直接番地なので別。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x013CE3, 24), Some(Insn::AddM32R32Sib));
        // 39 2C D5 10 24 71 00: CMP m32,r32 [disp32+index*8]。id 0x4bfd44 対応。
        assert_eq!(decode(0x392CD510247100, 56), Some(Insn::CmpM32R32Sibabs));
        // 03 BC 24 E0 00 00 00: ADD r64, [base+disp32] SIB。id 0x4d31d6 対応。
        assert_eq!(decode(0x03BC24E0000000, 56), Some(Insn::AddRSibd32));
        assert_eq!(decode(0x03BC24E0000000, 32), None);
        assert_eq!(decode(0x392CD510247100, 32), None);
        assert_eq!(decode(0x0114ED90257100, 32), None);
        // 83 3C C5 90 25 71 00 00: CMP m64,imm8 [disp32+index*8]。id 0x4c0a78 対応。
        assert_eq!(decode(0x833CC59025710000, 64), Some(Insn::CmpRmImm8Sibabs));
        assert_eq!(decode(0x833CC59025710000, 32), None);
        // 81 65 20 FF 0F 00 00: AND m64,imm32 [base+disp8]。echo/id 0x4c08a2 対応。
        // Ref: SPEC-X86-INTEL-SDM.
        assert_eq!(decode(0x816520FF0F0000, 56), Some(Insn::AndRm32ImmMem8));
        // F7 45 20 00 F0 FF FF: TEST m64,imm32 [base+disp8]。echo 0x4bfb84 対応。
        assert_eq!(decode(0xF7452000F0FFFF, 56), Some(Insn::TestRm32ImmMem8));
        assert_eq!(decode(0xF7452000F0FFFF, 48), None);
        assert_eq!(decode(0x816520FF0F0000, 48), None);
        assert_eq!(decode(0xFF24F528914E00, 24), None);
        assert_eq!(decode(0xFF8598FAFFFF, 40), None);
        // JMP [base+disp8] (FF /4 mod=01)。seq の停止点 0x47e635 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF6018, 24), Some(Insn::JmpRMem8));
        assert_eq!(decode(0xFF6018, 16), None);
        // MOVSX r32,r/m8 reg-direct (0F BE /r mod=11)。seq の停止点 0x40b775 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FBEC6, 24), Some(Insn::MovsxR32R8));
        // JMP [base+index*scale] (FF /4 SIB mod=00)。seq の停止点 0x40c83b に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF24CA, 24), Some(Insn::JmpRSib));
        assert_eq!(decode(0x630482, 24), Some(Insn::MovsxdSib));
        assert_eq!(decode(0x630571620C00, 48), Some(Insn::MovsxdRip));
        assert_eq!(decode(0x634304, 24), Some(Insn::MovsxdMem8));
        assert_eq!(decode(0x0F443D186D1700, 56), Some(Insn::CmoveRip));
        assert_eq!(decode(0x881DD1DE1600, 48), Some(Insn::MovM8R8Rip));
        assert_eq!(decode(0x2B042528000000, 56), Some(Insn::SubRSibabs));
        assert_eq!(decode(0x335DD8, 24), Some(Insn::XorRMem8));
        assert_eq!(decode(0xC1C808, 24), Some(Insn::RorRm32Imm8));
        assert_eq!(decode(0x0FAFC2, 24), Some(Insn::ImulRRm));
        assert_eq!(decode(0x800C2400, 32), Some(Insn::OrRm8ImmSib));
        assert_eq!(decode(0xFF25DA8F2600, 48), Some(Insn::JmpRRip));
        assert_eq!(decode(0x84FF, 16), Some(Insn::TestR8R8));
        assert_eq!(decode(0x8444240C, 32), Some(Insn::TestM8R8Sibd));
        assert_eq!(decode(0xFE0531A02B00, 48), Some(Insn::IncM8Rip));
        assert_eq!(decode(0x2047FF, 24), Some(Insn::AndM8R8Mem8));
        assert_eq!(decode(0x8810, 16), Some(Insn::MovM8R8Memnd));
        assert_eq!(decode(0x80A424B1000000F7, 64), Some(Insn::AndRm8ImmSibd32));
        assert_eq!(decode(0x812300FB, 32), Some(Insn::AndRm16ImmMemnd));
        assert_eq!(decode(0x8174240400010000, 64), Some(Insn::XorRm32ImmSibd));
        assert_eq!(decode(0x0F458C2488000000, 64), Some(Insn::CmovneR32Sibd32));
        assert_eq!(decode(0x83470C01, 32), Some(Insn::AddRmImm8Mem8));
        assert_eq!(decode(0x0F94C5, 24), Some(Insn::Sete));
        assert_eq!(decode(0x3B2E, 16), Some(Insn::CmpRMemnd));
        assert_eq!(decode(0x3905DFCF1D00, 48), Some(Insn::CmpRmRip));
        assert_eq!(decode(0x0F6F057CC61600, 56), Some(Insn::MovdqaLoadRip));
        assert_eq!(decode(0x0F6F45D0, 32), Some(Insn::MovdquLoadMem8));
        assert_eq!(decode(0x0F6F07, 24), Some(Insn::MovdquLoadMemnd));
        assert_eq!(decode(0x0F290506CB2100, 56), Some(Insn::MovapsStoreRip));
        assert_eq!(decode(0x0345B0, 24), Some(Insn::AddRMem8));
        assert_eq!(decode(0x2B4DC8, 24), Some(Insn::SubRMem8));
        assert_eq!(decode(0x80E580, 24), Some(Insn::AndRm8Imm));
        assert_eq!(decode(0x830D0000000040, 56), Some(Insn::OrRmImm8Rip));
        assert_eq!(decode(0x832577D21F00CF, 56), Some(Insn::AndRmImm8Rip));
        // SUB [RIP+disp32],imm8 (83 2D + disp32 + imm8)。head の停止点 0x417b1b に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x832D012D250001, 56), Some(Insn::SubRmImm8Rip));
        assert_eq!(decode(0x832D012D250001, 48), None);
        assert_eq!(decode(0x0F6E8500000000, 56), Some(Insn::MovdXmmM32));
        assert_eq!(decode(0x0F6E05930B1E00, 56), Some(Insn::MovdXmmRip));
        assert_eq!(decode(0x0931, 16), Some(Insn::OrM32R32Memnd));
        assert_eq!(decode(0xF7D0, 16), Some(Insn::NotRm32));
        assert_eq!(decode(0xF7D8, 16), Some(Insn::NegRm32));
        assert_eq!(decode(0xF7E1, 16), Some(Insn::MulRm32));
        // IMUL r/m32 (F7 /5)。ls -l 0x4a479e 対応。48 F7 EF は REX.W 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xF7EF, 16), Some(Insn::ImulRm32));
        assert_eq!(decode(0xF7EF, 8), None);
        assert_eq!(decode(0xF7F7, 16), Some(Insn::DivRm32));
        assert_eq!(decode(0xF7F9, 16), Some(Insn::IdivRm32));
        // DIV m32 SIB+disp8 (F7 /6 mod=01 rm=100)。F7 74 24 0C は [RSP+0x0C].
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xF774240C, 32), Some(Insn::DivRm32Sibd));
        // DIV m32 SIB mod=00 (F7 /6)。xxd 0x473876 の F7 34 24。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xF73424, 24), Some(Insn::DivRm32Sib));
        // MOV m16,imm16 mod=00 [base] (66 C7 /0)。xxd 0x4b240f の C7 07 6C 6C。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xC7076C6C, 32), Some(Insn::MovRm16ImmMemnd));
        assert_eq!(decode(0xF774240C, 24), None);
        assert_eq!(decode(0xA900000001, 40), Some(Insn::TestEaxImm));
        // TEST $0xfdff, %ax。blkid 0x47d8f3 の 66 A9 FF FD。
        assert_eq!(decode(0xA9FFFD, 24), Some(Insn::TestAxImm16));
        assert_eq!(decode(0x0B1500000000, 48), Some(Insn::OrRRip));
        assert_eq!(decode(0x090500000000, 48), Some(Insn::OrMRip));
        // OR r32,[base+index*scale] (0B /r mod=00 SIB)。0B 04 24 は orl (%rsp),%eax.
        // sed 0x5be0c9 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0B0424, 24), Some(Insn::OrRSib));
        assert_eq!(decode(0x0B1C9500200000, 56), Some(Insn::OrRSibabs));
        assert_eq!(decode(0x0B0424, 16), None);
        // CMP m32,r32 SIB [base+index*scale] (39 /r mod=00)。paste 0x5ad26b 対応。
        // 44 39 2C 24 は REX.R 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x392C24, 24), Some(Insn::CmpM32R32Sib));
        assert_eq!(decode(0x392C24, 16), None);
        // ADD r32,[base+index*scale] (03 /r mod=00 SIB)。md5sum 0x5ca46d 対応。
        // 44 03 0C 9F は REX.R 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x030C9F, 24), Some(Insn::AddRSib));
        assert_eq!(decode(0x030C9F, 8), None);
        // CMOVNE r64/r32, m64/m32 [RIP+disp32] (0F 45 05 + disp32)。ln 0x5a9e44 対応。
        // 48 0F 45 05 34 00 0C 00 は REX.W 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F450534000C00, 56), Some(Insn::CmovneRip));
        // CMOVBE r, [rip+disp32] (0F 46 05 + disp32)。sv 0x4512c9 の 0F 46 05 70 25 2C 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F460570252C00, 56), Some(Insn::CmovbeRip));
        assert_eq!(decode(0x0F460570252C00, 48), None);
        // CMP m32,imm32 RIP (81 3D + disp32 + imm32)。udhcpd 0x445747。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(
            decode(0x813D13E12C009BC42000, 80),
            Some(Insn::CmpRm32ImmRip)
        );
        assert_eq!(decode(0x813D13E12C009BC42000, 72), None);
        // CMP m16,imm16 mod=01 (66 81 /7)。blkid 0x47d6bf の 66 81 7D 38 53 EF。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x817D3853EF, 40), Some(Insn::CmpRm16ImmMem8));
        assert_eq!(decode(0x817D3853EF, 32), None);
        assert_eq!(decode(0x0F450534000C00, 48), None);
        // XOR r8,[base] (32 /r mod=00)。32 06 は XOR AL,[RSI].
        // cksum 0x5c7fc7 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x3206, 16), Some(Insn::XorR8M8Memnd));
        assert_eq!(decode(0x3206, 8), None);
        assert_eq!(decode(0x833F0F, 24), Some(Insn::CmpRmImm8Memnd));
        // CMP m32,imm8 mod=10 [base+disp32] (83 /7)。
        assert_eq!(decode(0x83BDD8FBFFFF00, 56), Some(Insn::CmpRmImm8Mem32));
        assert_eq!(decode(0x00C1EA08, 24), Some(Insn::ShrRm32Imm8));
        // CMP [RIP+disp32],imm8 (83 3D + disp32 + imm8)。
        assert_eq!(decode(0x833D0000000038, 56), Some(Insn::CmpRmImm8Rip));
        // CMOVB r,r/m (0F 42 /r)。
        assert_eq!(decode(0x0F42C2, 24), Some(Insn::Cmovb));
        assert_eq!(decode(0x0F45F0, 24), Some(Insn::Cmovne));
        assert_eq!(decode(0x0F44F8, 24), Some(Insn::Cmove));
        assert_eq!(decode(0x0F49C8, 24), Some(Insn::Cmovns));
        assert_eq!(decode(0x0F46E0, 24), Some(Insn::Cmovbe));
        // CMOVBE r, [base+disp8] (0F 46 mod=01)。test 0x4d2874 の 48 0F 46 6B 08。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F466B08, 32), Some(Insn::CmovbeMem8));
        assert_eq!(decode(0x0F465C2418, 40), Some(Insn::CmovbeR64Sibd));
        assert_eq!(decode(0x0F4610, 24), Some(Insn::CmovbeMemnd));
        // SUB r32, [base+index*scale] (2B /r SIB mod=00)。basename 0x4898fc の 2B 04 32。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x2B0432, 24), Some(Insn::SubRSib));
        // INC m32 [base+index*scale+disp32] (FF /0 SIB mod=10)。basename 0x4899d0。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF849490020000, 56), Some(Insn::IncRmSibd32));
        // ADD m32, r32 SIB+disp32 (01 /r mod=10)。basename 0x48995c の 01 AC 84 90 02 00 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x01AC8490020000, 56), Some(Insn::AddM32R32Sibd32));
        assert_eq!(decode(0x0F47CA, 24), Some(Insn::Cmova));
        assert_eq!(decode(0x0F43C0, 24), Some(Insn::Cmovae));
        assert_eq!(decode(0x0F434608, 32), Some(Insn::CmovaeMem8));
        assert_eq!(decode(0x0F448570FEFFFF, 56), Some(Insn::CmoveM64));
        assert_eq!(decode(0x0F44A518FFFFFF, 56), Some(Insn::CmoveM64));
        // CMOVNE r64,m64 mod=10 [base+disp32] (0F 45)。grep 0x442f5f 対応。
        // 0F 45 85 58 FF FF FF は CMOVNE RAX,[RBP-0xA8].
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F458558FFFFFF, 56), Some(Insn::CmovneM64));
        assert_eq!(decode(0x0F458558FFFFFF, 48), None);
        assert_eq!(decode(0x69C788000000, 48), Some(Insn::ImulRImm));
        // IMUL r64, [SIB+disp8], imm32。mktemp 0x4d85cf の 69 44 24 08 01 00 01 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x6944240801000100, 64), Some(Insn::ImulRImmSibd));
        // MOVW [base+index*scale+disp32],imm16。gzip 0x485910 の C7 84 03 6E 0E 00 00 08 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(
            decode(0xC784036E0E00000800, 72),
            Some(Insn::MovRm16ImmSibd32)
        );
        // MOVW [base+disp32],imm16。gzip 0x485966 の C7 83 CE 12 00 00 08 00。
        assert_eq!(decode(0xC783CE1200000800, 64), Some(Insn::MovRm16ImmDisp32));
        assert_eq!(decode(0xC785000000000100, 64), Some(Insn::MovRm16ImmM32));
        assert_eq!(decode(0xC784000000000100, 64), None);
        // MOV [base+index*scale+disp32],r。66 付きは16ビット。gzip 0x4859e4。
        assert_eq!(decode(0x898c93ec120000, 56), Some(Insn::MovSibd32Eax));
        // INCW [base+index*scale+disp32]。gzip 0x484ac0 の FF 84 B0 84 04 00 00。
        assert_eq!(decode(0xff84b084040000, 56), Some(Insn::IncRmSibd32));
        // SHL m8,1 [base+disp32]。gzip 0x484b2e の D0 A0 F1 2A 00 00。
        assert_eq!(decode(0xD0A0F12A0000, 48), Some(Insn::ShlM81Mem32));
        // CMPW [base+index*scale],imm8。gzip 0x4846ab の 83 3C 87 00。
        assert_eq!(decode(0x833c8700, 32), Some(Insn::CmpRmImm8Sib));
        // CMP [base], r。66 付きは16ビット。gzip 0x4845d8 の 39 03。
        assert_eq!(decode(0x3903, 16), Some(Insn::CmpRmMemnd));
        // CMP [base+index*scale], r。gzip 0x4845a8 の 39 24 AF。
        assert_eq!(decode(0x3924af, 24), Some(Insn::CmpM32R32Sib));
        // MOV r16, [base]。gzip 0x4847b6 の 8B 06。
        assert_eq!(decode(0x8b06, 16), Some(Insn::MovEaxMemnd));
        // ADD r16, [base]。gzip 0x4847b9 の 03 01。
        assert_eq!(decode(0x0301, 16), Some(Insn::AddRMemnd));
        // DEC [base+disp32]。gzip 0x484714 の FF 8B F4 2A 00 00。
        assert_eq!(decode(0xff8bf42a0000, 48), Some(Insn::DecRmMem32));
        // SUB [base+disp32], r32。gzip 0x48473b の 29 83 F8 2A 00 00。
        assert_eq!(decode(0x2983f82a0000, 48), Some(Insn::SubM32R32Mem32));
        // INC [base+disp32]。66 付きは16ビット。gzip 0x484a42 の FF 82 A8 13 00 00。
        assert_eq!(decode(0xff82a8130000, 48), Some(Insn::IncRmMem32));
        // ADD [base+index*scale+disp32], r。gzip 0x484a11 の 01 8C 82 64 13 00 00。
        assert_eq!(decode(0x018c8264130000, 56), Some(Insn::AddM32R32Sibd32));
        // CMPW [base+index*scale+disp32],imm8。gzip 0x485212 の 83 BC 8C 66 13 00 00 00。
        assert_eq!(decode(0x83bc8c6613000000, 64), Some(Insn::CmpRmImm8Sibd32));
        // AND [base+index*scale], r32。bzip2 0x47f93d の 21 0C 94。
        assert_eq!(decode(0x210c94, 24), Some(Insn::AndM32R32Sib));
        // AND (%rdi), %rax。chat 0x4d3473 の 21 07。
        assert_eq!(decode(0x2107, 16), Some(Insn::AndM32R32Memnd));
        assert_eq!(decode(0x310A, 16), Some(Insn::XorM32R32Memnd));
        assert_eq!(decode(0x314A28, 24), Some(Insn::XorM32R32Mem8));
        assert_eq!(decode(0x314C2408, 32), Some(Insn::XorM32R32Sibd));
        assert_eq!(decode(0x23842410000000, 56), Some(Insn::AndRSibd32));
        assert_eq!(decode(0x318AA0000000, 48), Some(Insn::XorM32R32Mem32));
        // SHL [base+disp8],imm8。bzip2 0x480237 の C1 67 70 08。
        assert_eq!(decode(0xC1677008, 32), Some(Insn::ShlM32Imm8Mem8));
        // ADD [SIB+disp8],imm32。bzip2 0x480dcd の 81 44 24 28 02 01 00 00。
        assert_eq!(decode(0x8144242802010000, 64), Some(Insn::AddRm32ImmSibd));
        assert_eq!(decode(0x81435000020000, 56), Some(Insn::AddRm32ImmMem8));
        // OR r, [SIB+disp32]。bzip2 0x480ec8 の 0B 94 07 98 00 00 00。
        assert_eq!(decode(0x0B940798000000, 56), Some(Insn::OrRSibd32));
        // OR [index*scale+disp32], r。dd 0x4cde66 の 09 04 CD 90 36 71 00。
        assert_eq!(decode(0x0904CD00200000, 56), Some(Insn::OrM32R32Sibabs));
        // IMUL r, [SIB], imm32。dd 0x4067c3 の 69 0C 24 40 42 0F 00。
        assert_eq!(decode(0x690C2440420F00, 56), Some(Insn::ImulRImmSib));
        // IMUL $0x3e8, 0x4(%rbx), %eax。ifplugd 0x4264b0 の 69 43 04 E8 03 00 00。
        assert_eq!(decode(0x694304E8030000, 56), Some(Insn::ImulRImmMem8));
        // SBB $0xff, 0x14(%rsp)。fsck 0x4d272f の 83 5C 24 14 FF。
        assert_eq!(decode(0x835C2414FF, 40), Some(Insn::SbbRmImm8Sibd));
        // MOVSX (%rax,%rax,1), %rax。iostat 0x4be9fb の 0F BF 84 00。
        assert_eq!(
            decode(0x0FBF840000000000, 64),
            Some(Insn::MovsxR32M16Sibd32)
        );
        assert_eq!(decode(0x0FBF4550, 32), Some(Insn::MovsxR32M16Mem8));
        assert_eq!(decode(0x0FBFF6, 24), Some(Insn::MovsxR32R16));
        assert_eq!(
            decode(0x0FB70C9500200000, 64),
            Some(Insn::MovzxR32M16Sibabs)
        );
        // DIVSD xmm,m64 RIP。dd 0x4928e8 の 0F 5E 05 + disp32。
        assert_eq!(decode(0x0F5E05F80F0000, 56), Some(Insn::DivsdXmmM64Rip));
        assert_eq!(decode(0x0F5EC8, 24), Some(Insn::Divsd));
        assert_eq!(decode(0x0F5DC1, 24), Some(Insn::Minsd));
        // FLD m80 RIP。dd 0x4d0e58 の DB 2D + disp32。
        assert_eq!(decode(0xDB2DFA0F0000, 48), Some(Insn::FldM80Rip));
        assert_eq!(decode(0x6B1567FD1A0038, 56), Some(Insn::ImulRImm8Rip));
        assert_eq!(decode(0x6905F60F000005000000, 80), Some(Insn::ImulRImmRip));
        assert_eq!(decode(0x6BF638, 24), Some(Insn::ImulRImm8));
        assert_eq!(decode(0x6B44242858, 40), Some(Insn::ImulRImm8Sibd));
        // IMUL $0xa, 0x1c(%rax), %ecx。nmeter 0x44a5eb の 6B 48 1C 0A。
        assert_eq!(decode(0x6B481C0A, 32), Some(Insn::ImulRImm8Mem8));
        assert_eq!(decode(0x6B2C2448, 32), Some(Insn::ImulRImm8Sib));
        assert_eq!(decode(0x814C241C80080000, 64), Some(Insn::OrRm32ImmSibd));
        assert_eq!(decode(0x8164241400FEFFFF, 64), Some(Insn::AndRm32ImmSibd));
        assert_eq!(decode(0x8074241B01, 40), Some(Insn::XorRm8ImmSibd));
        assert_eq!(decode(0x80340706, 32), Some(Insn::XorRm8ImmSib));
        assert_eq!(decode(0x803001, 24), Some(Insn::XorRm8ImmMemnd));
        assert_eq!(decode(0x300C17, 24), Some(Insn::XorM8R8Sib));
        assert_eq!(decode(0x280C07, 24), Some(Insn::SubM8R8Sib));
        assert_eq!(decode(0x80040780, 32), Some(Insn::AddRm8ImmSib));
        assert_eq!(decode(0x2BAC2CC0000000, 56), Some(Insn::SubRSibd32));
        assert_eq!(decode(0x00C1F908, 24), Some(Insn::SarRm32Imm8));
        // BT r/m32,r32 (0F A3 /r mod=11)。wc の停止点 0x5b380d に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FA3E8, 24), Some(Insn::BtR32Rm));
        assert_eq!(decode(0x0FA3E8, 8), None);
        assert_eq!(decode(0x00D3FF, 16), Some(Insn::SarRm32Cl));
        assert_eq!(decode(0x00D3E0, 16), Some(Insn::ShlRm32Cl));
        assert_eq!(decode(0xD3C4, 16), Some(Insn::RolRm32Cl));
        assert_eq!(decode(0x8123FFFAFFFF, 48), Some(Insn::AndRm32ImmMemnd));
        assert_eq!(decode(0x8F4740, 24), Some(Insn::PopM64Mem8));
        assert_eq!(decode(0xFF7340, 24), Some(Insn::PushRmMem8));
        assert_eq!(decode(0x00D1FF, 16), Some(Insn::SarRm321));
        // ROL r/m32,1 (D1 /0 mod=11)。D1 C2 は roll $1,%edx.
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x00D1C2, 16), Some(Insn::RolRm321));
        assert_eq!(decode(0x00D1C2, 8), None);
        // ROR r/m64,1 (D1 /1 mod=11)。sha512sum 0x4b47c4 の 48 D1 C9。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x00D1C9, 16), Some(Insn::RorRm321));
        // ADD r,[RIP+disp32] (03 05 + disp32)。
        assert_eq!(decode(0x030500000000, 48), Some(Insn::AddRRip));
        // MOVZX r32,m16 mod=10 (0F B7 /r)。
        assert_eq!(decode(0x0FB7B7F0020000, 56), Some(Insn::MovzxR32M16Mem32));
        assert_eq!(
            decode(0xC78405A0FBFFFF00000000, 88),
            Some(Insn::MovRmImmSibd32)
        );
        assert_eq!(decode(0xC7042410000000, 56), Some(Insn::MovRmImmSib));
        assert_eq!(
            decode(0xC704251406000002000000, 88),
            Some(Insn::MovRmImmSibabs)
        );
        // C7 04 CD + disp32 + imm32: MOV [disp32+index*8],imm32。echo/id 0x4bfc0e 対応。
        assert_eq!(
            decode(0xC704CDC023710000000000, 88),
            Some(Insn::MovRmImmSibabs)
        );
        assert_eq!(decode(0x85D2, 16), Some(Insn::TestRm32));
        assert_eq!(decode(0x0F285710, 32), Some(Insn::MovapsLoadMem8));
        assert_eq!(decode(0x0F28F5, 24), Some(Insn::MovapsLoadXmm));
        assert_eq!(decode(0x0FBDC0, 24), Some(Insn::BsrRRm));
        assert_eq!(decode(0x3C02, 16), Some(Insn::CmpAlImm));
        assert_eq!(decode(0x3B3C2510000000, 56), Some(Insn::CmpRSibabs));
        assert_eq!(decode(0x873DB6381A00, 48), Some(Insn::XchgRRip));
        assert_eq!(decode(0xC60000, 24), Some(Insn::MovRm8ImmMemnd));
        // MOVB [RAX],0x25 (C6 00 25): stat 0x40c912 対応。imm 下位3=101 でも decode する。
        // MR形式の where 地雷対策 (M8 で ModRM 位置を見る).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xC60025, 24), Some(Insn::MovRm8ImmMemnd));
        assert_eq!(decode(0xC60025, 16), None);
        assert_eq!(decode(0x0FB77416FE, 40), Some(Insn::MovzxR32M16Sibd));
        assert_eq!(decode(0x8A0E, 16), Some(Insn::MovR8M8Memnd));
        assert_eq!(decode(0xFF157D111A00, 48), Some(Insn::CallRRip));
        assert_eq!(decode(0x0F744810, 32), Some(Insn::PcmpeqbMem8));
        assert_eq!(decode(0x019578FEFFFF, 48), Some(Insn::AddM32R32Mem32));
        assert_eq!(decode(0xF7C400080000, 48), Some(Insn::TestRm32Imm));
        assert_eq!(decode(0xF7C60002, 32), Some(Insn::TestRm16Imm));
        assert_eq!(decode(0x0FEFC0, 24), Some(Insn::Pxor));
        assert_eq!(decode(0x0FBCC0, 24), Some(Insn::BsfRRm));
        assert_eq!(decode(0x0FD7C0, 24), Some(Insn::Pmovmskb));
        assert_eq!(decode(0x0F74C1, 24), Some(Insn::Pcmpeqb));
        // MULSD xmm,xmm (F2 0F 59 /r mod=11)。seq の停止点 0x5adf8c に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F59C2, 24), Some(Insn::Mulsd));
        assert_eq!(decode(0x0F59C2, 8), None);
        // ADDSD xmm,m64 SIB mod=00 (F2 0F 58)。seq の停止点 0x5adf90 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F580424, 32), Some(Insn::AddsdM64Sib));
        assert_eq!(decode(0x0F580424, 24), None);
        // ADDSD xmm,m64 SIB+disp8 (F2 0F 58)。seq 0x499253 の 0F 58 44 24 10。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F58442410, 40), Some(Insn::AddsdXmmM64Sibd));
        assert_eq!(decode(0x0F58442410, 32), None);
        // ANDPD xmm,xmm / xmm,[RIP+disp32] (66 0F 54)。seq の停止点 0x45b75b に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F54C0, 24), Some(Insn::Andpd));
        assert_eq!(decode(0x0F54C0, 16), None);
        assert_eq!(decode(0x0F540D1DFE1900, 56), Some(Insn::AndpdRip));
        assert_eq!(decode(0x0F540D1DFE1900, 48), None);
        // UCOMISD xmm,xmm (66 0F 2E /r mod=11)。seq の停止点 0x45b74d に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F2EC0, 24), Some(Insn::Ucomisd));
        assert_eq!(decode(0x0F2EC0, 16), None);
        // UCOMISD xmm,m64 mod=00/01/10/RIP (66 0F 2E)。seq の停止点 0x45b763 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F2E03, 24), Some(Insn::UcomisdMemnd));
        assert_eq!(decode(0x0F2E03, 16), None);
        assert_eq!(decode(0x0F2E4840, 32), Some(Insn::UcomisdMem8));
        assert_eq!(decode(0x0F2E4840, 24), None);
        assert_eq!(decode(0x0F2E8300000000, 56), Some(Insn::UcomisdMem32));
        assert_eq!(decode(0x0F2E8300000000, 48), None);
        assert_eq!(decode(0x0F2E0D351A1A00, 56), Some(Insn::UcomisdRip));
        assert_eq!(decode(0x0F2E0D351A1A00, 48), None);
        assert_eq!(decode(0x0F76C0, 24), Some(Insn::Pcmpeqd));
        assert_eq!(decode(0x0FDAEC, 24), Some(Insn::Pminub));
        // PMAXUB xmm,xmm (66 0F DE /r)。df 0x4d0bcd 対応。66 剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FDED8, 24), Some(Insn::Pmaxub));
        assert_eq!(decode(0x0FDED8, 16), None);
        // AND AX,imm16 (66 25 + imm16)。seq の停止点 0x476e57 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x250C00, 24), Some(Insn::AndAxImm16));
        assert_eq!(decode(0x250C00, 8), None);
        // CMP AX,imm16 (66 3D + imm16)。seq の停止点 0x476e5b に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x3D0800, 24), Some(Insn::CmpAxImm16));
        assert_eq!(decode(0x3D0800, 8), None);
        // ADD r/m16,imm16 (66 81 /0 mod=11)。seq の停止点 0x4c4677 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x81C6FF03, 32), Some(Insn::AddRm16Imm));
        assert_eq!(decode(0x81C6FF03, 8), None);
        // AND r/m16,imm16 (66 81 /4 mod=11)。seq の停止点 0x40b7f1 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x81E2FF08, 32), Some(Insn::AndRm16Imm));
        // CMP r/m16,imm16 (66 81 /7)。basename 0x4bfaa8 の 66 81 FF C0 0F。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x81FFC00F, 32), Some(Insn::CmpRm16Imm));
        assert_eq!(decode(0x81E2FF08, 8), None);
        // PMINUB xmm,m128 mod=00/01/10 (66 0F DA /r、SIBなし)。head の停止点 0x4dddd5 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FDA03, 24), Some(Insn::PminubMemnd));
        assert_eq!(decode(0x0FDA03, 16), None);
        assert_eq!(decode(0x0FDA4050, 32), Some(Insn::PminubMem8));
        assert_eq!(decode(0x0FDA4050, 24), None);
        assert_eq!(decode(0x0FDA8300000000, 56), Some(Insn::PminubMem32));
        assert_eq!(decode(0x0FDA8300000000, 48), None);
        // FNSTCW/FLDCW m16 mod=00/01/10 (D9 /7//5)。seq の停止点 0x476e4a に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xD93B, 16), Some(Insn::FnstcwMemnd));
        assert_eq!(decode(0xD93B, 24), None);
        assert_eq!(decode(0xD97DC6, 24), Some(Insn::FnstcwMem8));
        assert_eq!(decode(0xD97DC6, 8), None);
        assert_eq!(decode(0xD9BB00000000, 48), Some(Insn::FnstcwMem32));
        assert_eq!(decode(0xD9BB00000000, 56), None);
        assert_eq!(decode(0xD92B, 16), Some(Insn::FldcwMemnd));
        assert_eq!(decode(0xD92B, 24), None);
        assert_eq!(decode(0xD96DC6, 24), Some(Insn::FldcwMem8));
        assert_eq!(decode(0xD96DC6, 8), None);
        assert_eq!(decode(0xD9AB00000000, 48), Some(Insn::FldcwMem32));
        assert_eq!(decode(0xD9AB00000000, 56), None);
        assert_eq!(decode(0x8305DF641F0001, 56), Some(Insn::AddRm32Imm8Rip));
        assert_eq!(decode(0x0FEBC4, 24), Some(Insn::Por));
        // POR xmm,m128 SIB+disp32 (66 0F EB mod=10 rm=100)。grep 0x43d15b 対応。
        // 66 は剥がし済み。0F EB 84 9D C0 DFFF FF は por xmm0,[rbp+rbx*4-0x2040].
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FEB849DC0DFFFFF, 64), Some(Insn::PorSibd32));
        assert_eq!(decode(0x0FEB849DC0DFFFFF, 56), None);
        assert_eq!(decode(0x0F62C0, 24), Some(Insn::Punpckldq));
        assert_eq!(decode(0x0F6CC0, 24), Some(Insn::Punpcklqdq));
        assert_eq!(decode(0x0F6FC0, 24), Some(Insn::MovdquLoadXmm));
        // REX 剥離後の代表値：44 0F 6F CD (MOVDQA xmm9,xmm5) は 0F 6F CD として decode する。
        assert_eq!(decode(0x0F6FCD, 24), Some(Insn::MovdquLoadXmm));
        assert_eq!(decode(0x0F6F4020, 32), Some(Insn::MovdquLoadMem8));
        assert_eq!(decode(0x0F6F07, 24), Some(Insn::MovdquLoadMemnd));
        // MOVDQU m128,xmm (F3 0F 7F) と MOVDQA m128,xmm (66 0F 7F)。F3/66 は剥がし済み。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F7FC0, 24), Some(Insn::MovdquStoreXmm));
        assert_eq!(decode(0x0F7F07, 24), Some(Insn::MovdquStoreMemnd));
        assert_eq!(decode(0x0F7F4020, 32), Some(Insn::MovdquStoreMem8));
        assert_eq!(decode(0x88042511060000, 56), Some(Insn::MovSibabsR8));
        assert_eq!(decode(0x0FDBC1, 24), Some(Insn::Pand));
        assert_eq!(decode(0x0FD60500000000, 56), Some(Insn::MovqM64XmmRip));
        assert_eq!(decode(0x0F7E05F1D11F00, 56), Some(Insn::MovqXmmM64Rip));
        assert_eq!(decode(0x0F10841590FBFFFF, 64), Some(Insn::MovupsLoadSibd32));
        assert_eq!(decode(0x0F101CCD10000000, 64), Some(Insn::MovupsLoadSibabs));
        assert_eq!(
            decode(0x0F11841590FBFFFF, 64),
            Some(Insn::MovupsStoreSibd32)
        );
        assert_eq!(
            decode(0x0F29841590FBFFFF, 64),
            Some(Insn::MovapsStoreSibd32)
        );
        // C7 /0 m64,imm32 (RBP+disp32)。
        assert_eq!(decode(0xC7850000000000000000, 80), Some(Insn::MovRmImmM32));
        assert_eq!(decode(0xC7839004000001000000, 80), Some(Insn::MovRmImmM32));
        assert_eq!(decode(0xC74004FFFFFFFF, 56), Some(Insn::MovRmImmM8));
        assert_eq!(decode(0xC700FFFFFFFF, 48), Some(Insn::MovRmImmMemnd));
        assert_eq!(decode(0xC744240810000000, 64), Some(Insn::MovRmImmSibd));
        // ループと近傍ジャンプ：LOOP rel8 (E2)、JMP rel32 (E9)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xE2FE, 16), Some(Insn::Loop));
        assert_eq!(decode(0xE9_0000_0010, 40), Some(Insn::JmpRel32));
        // 実バイナリ頻出イディオム：XOR r/m32,r32 (31 /r。31 C0 はゼロ化)、SUB EAX,imm32 (2D)、
        // MOV r/m32,r32 (89 /r。89 E5 は関数枠の入口)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x31C0, 16), Some(Insn::XorRm32));
        assert_eq!(decode(0x31C9, 16), Some(Insn::XorRm32));
        assert_eq!(decode(0x3108, 16), Some(Insn::XorM32R32Memnd));
        assert_eq!(decode(0x2D_0000_0001, 40), Some(Insn::SubEax));
        assert_eq!(decode(0x29C8, 16), Some(Insn::SubRm32));
        assert_eq!(decode(0x29D8, 16), Some(Insn::SubRm32));
        assert_eq!(decode(0x89E5, 16), Some(Insn::MovMr32));
        assert_eq!(decode(0x89D8, 16), Some(Insn::MovMr32));
        assert_eq!(decode(0xC9, 8), Some(Insn::EnLeave));
        // PUSH/POP r32 全レジスタ：PUSH 50+r、POP 58+r。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x50, 8), Some(Insn::PushEax));
        assert_eq!(decode(0x51, 8), Some(Insn::PushEcx));
        assert_eq!(decode(0x52, 8), Some(Insn::PushEdx));
        assert_eq!(decode(0x53, 8), Some(Insn::PushEbx));
        assert_eq!(decode(0x54, 8), Some(Insn::PushEsp));
        assert_eq!(decode(0x55, 8), Some(Insn::PushEbp));
        assert_eq!(decode(0x56, 8), Some(Insn::PushEsi));
        assert_eq!(decode(0x57, 8), Some(Insn::PushEdi));
        assert_eq!(decode(0x58, 8), Some(Insn::PopEax));
        assert_eq!(decode(0x59, 8), Some(Insn::PopEcx));
        assert_eq!(decode(0x5A, 8), Some(Insn::PopEdx));
        assert_eq!(decode(0x5B, 8), Some(Insn::PopEbx));
        assert_eq!(decode(0x5C, 8), Some(Insn::PopEsp));
        assert_eq!(decode(0x5D, 8), Some(Insn::PopEbp));
        assert_eq!(decode(0x5E, 8), Some(Insn::PopEsi));
        assert_eq!(decode(0x5F, 8), Some(Insn::PopEdi));
        // EAX-imm32 群の残り：AND (25)、OR (0D)、XOR imm (35)。
        // ADD (05)/SUB (2D)/CMP (3D) と合わせ6種が揃う。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x25_1234_5678, 40), Some(Insn::AndEax));
        assert_eq!(decode(0x0D_FFFF_FFFF, 40), Some(Insn::OrEax));
        // OR AX,imm16 (66 0D)。seq 0x4d74c9 の 66 0D FE 3F。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0DFE3F, 24), Some(Insn::OrAxImm16));
        // FLD m80 SIB (DB /5)。seq 0x4d74d4 の DB 2C 24。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDB2C24, 24), Some(Insn::FldM80Sib));
        // FSTP m80 SIB+disp8 (DB /7)。seq 0x4d74d7 の DB 7C 24 20。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDB7C2420, 32), Some(Insn::FstpM80Sibd));
        // FADD ST(0), ST(0) (D8 C0)。seq 0x4d097d。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xD8C0, 16), Some(Insn::FaddSt));
        // FLDZ (D9 EE)。seq 0x4d097f。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xD9EE, 16), Some(Insn::Fldz));
        // FXCH ST(1) (D9 C9)。seq 0x4d0981。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xD9C9, 16), Some(Insn::FxchSt));
        // FUCOMI ST(1) (DB E9)。seq 0x4d0983。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDBE9, 16), Some(Insn::FucomiSt));
        // FUCOMIP ST(1) (DF E9)。dd 0x4d0ea6。
        assert_eq!(decode(0xDFE9, 16), Some(Insn::FucomipSt));
        // FMUL m32 RIP (D8 /1)。seq 0x4d0bf4 の D8 0D FA 0F 00 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xD80DFA0F0000, 48), Some(Insn::FmulM32Rip));
        // SUB m32,imm8 SIB+disp8 (83 /5)。seq 0x4d0bfa の 83 6C 24 58 1C。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x836C24581C, 40), Some(Insn::SubRmImm8Sibd));
        // XOR m64,imm8 SIB+disp8 (83 /6)。sort 0x4d3045 の 83 74 24 10 07。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x8374241007, 40), Some(Insn::XorRmImm8Sibd));
        // FNSTCW m16 SIB+disp8 (D9 /7)。seq 0x4d0c17 の D9 7C 24 4E。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xD97C244E, 32), Some(Insn::FnstcwSibd));
        // FLDCW m16 SIB+disp8 (D9 /5)。seq 0x4d0c2d の D9 6C 24 4C。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xD96C244C, 32), Some(Insn::FldcwSibd));
        // FISTP m64 SIB+disp8 (DF /7)。seq 0x4d0c31 の DF 7C 24 30。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDF7C2430, 32), Some(Insn::FistpM64Sibd));
        // FILD m64 SIB+disp8 (DF /5)。seq 0x4d0c4d の DF 6C 24 30。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDF6C2430, 32), Some(Insn::FildM64Sibd));
        // AND r32, [SIB+disp8] (23 /r)。seq 0x4d0d34 の 23 7C 24 3C。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x237C243C, 32), Some(Insn::AndRSibd));
        assert_eq!(decode(0x35_0000_00FF, 40), Some(Insn::XorImm));
        // シフト：SHL EAX,imm8 (C1 E0 ib)、SHR EAX,imm8 (C1 E8 ib)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x00C1_E002, 24), Some(Insn::ShlRm32Imm8));
        assert_eq!(decode(0x00C1_E81F, 24), Some(Insn::ShrRm32Imm8));
        assert_eq!(decode(0x00C1_E320, 24), Some(Insn::ShlRm32Imm8));
        // /6 (110) や mod=00 は別命令であり一致しない。
        assert_eq!(decode(0x00C1_F002, 24), None);
        assert_eq!(decode(0x00C1_2002, 24), None);
        // INT 0x80 (CD 80)：x86-32 のシステムコール命令。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xCD80, 16), Some(Insn::Int80));
        assert_eq!(decode(0xCD81, 16), None);
        // LEA 汎用形：base/index 任意。dst=reg は実行側で抽出する。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x008D_4310, 24), Some(Insn::LeaM8));
        assert_eq!(decode(0x008D_4B10, 24), Some(Insn::LeaM8));
        assert_eq!(decode(0x008D_8310, 24), None);
        assert_eq!(decode(0x8D83_7856_3412, 48), Some(Insn::LeaM32));
        assert_eq!(decode(0x8D8B_7856_3412, 48), Some(Insn::LeaM32));
        // SIB+disp32 形は 56ビット長でなければ一致しない。
        assert_eq!(decode(0x8D84_7856_3412, 48), None);
        assert_eq!(decode(0x8D43_7856_3412, 48), None);
        assert_eq!(decode(0x8D03, 16), Some(Insn::LeaMnd));
        assert_eq!(decode(0x8D1B, 16), Some(Insn::LeaMnd));
        assert_eq!(decode(0x8D05, 16), None);
        assert_eq!(decode(0x8D05_7856_3412, 48), Some(Insn::LeaAbs));
        assert_eq!(decode(0x008D_0433, 24), Some(Insn::LeaSib));
        assert_eq!(decode(0x008D_0425, 24), None);
        assert_eq!(decode(0x8D44_3310, 32), Some(Insn::LeaSibd));
        assert_eq!(decode(0x8D44_7B10, 32), Some(Insn::LeaSibd));
        assert_eq!(decode(0x008D_8473_1000_0000, 56), Some(Insn::LeaSibd32));
        assert_eq!(decode(0x008D_84FB_1000_0000, 56), Some(Insn::LeaSibd32));
        assert_eq!(decode(0x008D_0475_1000_0000, 56), Some(Insn::LeaSibabs));
        assert_eq!(decode(0x008D_04F5_1000_0000, 56), Some(Insn::LeaSibabs));
        assert_eq!(decode(0x008D_0433_1000_0000, 56), None);
        assert_eq!(decode(0x39C8, 16), Some(Insn::CmpRm32));
        assert_eq!(decode(0x39D8, 16), Some(Insn::CmpRm32));
        assert_eq!(decode(0x39AD60FEFFFF, 48), Some(Insn::CmpRmMem32));
        assert_eq!(decode(0x0F43AD68FEFFFF, 56), Some(Insn::CmovaeM64));
        assert_eq!(decode(0x033C2500000000, 56), Some(Insn::AddRSibabs));
        assert_eq!(decode(0x21C8, 16), Some(Insn::AndRm32));
        assert_eq!(decode(0x21D8, 16), Some(Insn::AndRm32));
        assert_eq!(decode(0x09C8, 16), Some(Insn::OrRm32));
        assert_eq!(decode(0x09D8, 16), Some(Insn::OrRm32));
        // mod=01 の 39 /r は register-direct ではなく一致しない。
        assert_eq!(decode(0x397C, 16), None);
        // ModRM 汎用形：base は実行側で抽出する。SIB (rm=100) と絶対番地 (rm=101)
        // は別 Insn であり一致しない。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x008B_4310, 24), Some(Insn::MovEaxMem8));
        assert_eq!(decode(0x008B_4B10, 24), Some(Insn::MovEaxMem8));
        assert_eq!(decode(0x0089_43F0, 24), Some(Insn::MovMemEax8));
        // base/reg 任意：MOV ECX,[EBP+disp8] (8B 4D ..) も同じ Insn。
        assert_eq!(decode(0x008B_4D10, 24), Some(Insn::MovEaxMem8));
        assert_eq!(decode(0x0089_4DF0, 24), Some(Insn::MovMemEax8));
        assert_eq!(decode(0x008B_4410, 24), None);
        assert_eq!(decode(0x8B03, 16), Some(Insn::MovEaxMemnd));
        assert_eq!(decode(0x8B0B, 16), Some(Insn::MovEaxMemnd));
        assert_eq!(decode(0x0313, 16), Some(Insn::AddRMemnd));
        assert_eq!(decode(0x8903, 16), Some(Insn::MovMemndEax));
        assert_eq!(decode(0x8B00, 16), Some(Insn::MovEaxMemnd));
        assert_eq!(decode(0x8B04, 16), None);
        assert_eq!(decode(0x8B05, 16), None);
        assert_eq!(decode(0x8B83_7856_3412, 48), Some(Insn::MovEaxMem32));
        assert_eq!(decode(0x8B8B_7856_3412, 48), Some(Insn::MovEaxMem32));
        assert_eq!(decode(0x8983_7856_3412, 48), Some(Insn::MovMemEax32));
        assert_eq!(decode(0x8B84_7856_3412, 48), None);
        assert_eq!(decode(0x8B05_7856_3412, 48), Some(Insn::MovEaxAbs));
        assert_eq!(decode(0x8905_7856_3412, 48), Some(Insn::MovAbsEax));
        // reg 任意：MOV [RIP+disp32],RDI (89 3D ..) も同じ Insn。
        assert_eq!(decode(0x893D_C2D6_1F00, 48), Some(Insn::MovAbsEax));
        // mod違い・長さ違いは一致しない。
        assert_eq!(decode(0x8B43_7856_3412, 48), None);
        assert_eq!(decode(0x8B83_7856_3412, 32), None);
        assert_eq!(decode(0x008B_8310, 24), None);
        // SIB 汎用形：scale/index/base は実行側で抽出する。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x008B_0433, 24), Some(Insn::MovEaxSib));
        assert_eq!(decode(0x008B_0434, 24), Some(Insn::MovEaxSib));
        assert_eq!(decode(0x008B_0425, 24), None);
        assert_eq!(decode(0x0089_0433, 24), Some(Insn::MovSibEax));
        assert_eq!(decode(0x8B44_3310, 32), Some(Insn::MovEaxSibd));
        assert_eq!(decode(0x8B44_7B10, 32), Some(Insn::MovEaxSibd));
        // reg 任意：MOV ECX,[EBX+ESI*2+disp8] (8B 4C 73 ..) も同じ Insn。
        assert_eq!(decode(0x8B4C_7310, 32), Some(Insn::MovEaxSibd));
        assert_eq!(decode(0x8944_33F0, 32), Some(Insn::MovSibdEax));
        assert_eq!(decode(0x8B04_3310, 32), None);
        assert_eq!(decode(0x008B_8473_1000_0000, 56), Some(Insn::MovEaxSibd32));
        assert_eq!(decode(0x008B_84FB_1000_0000, 56), Some(Insn::MovEaxSibd32));
        assert_eq!(decode(0x0089_84FB_1000_0000, 56), Some(Insn::MovSibd32Eax));
        assert_eq!(decode(0x008B_0475_1000_0000, 56), Some(Insn::MovEaxSibabs));
        assert_eq!(decode(0x008B_04F5_1000_0000, 56), Some(Insn::MovEaxSibabs));
        assert_eq!(decode(0x0089_04F5_1000_0000, 56), Some(Insn::MovSibabsEax));
        assert_eq!(decode(0x008B_0433_1000_0000, 56), None);
        // 長さ違いは一致しない。
        assert_eq!(decode(0x008B_8473_1000_0000, 32), None);
        // 長さ違いは一致しない。
        assert_eq!(decode(0x90, 16), None);
        assert_eq!(decode(0xFFFF_FFFF, 32), None);
        // OR r/m8,imm8 reg-direct (80 /1 mod=11)。80 CD 08 は OR CH,8。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x80CD08, 24), Some(Insn::OrRm8Imm));
        assert_eq!(decode(0x80C808, 24), Some(Insn::OrRm8Imm));
        assert_eq!(decode(0x80CD08, 16), None);
        // MOVQ xmm,[base+disp8] (F3 0F 7E mod=01)。F3 は実行側で剥がすため decode は 0F 7E から。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F7E4338, 32), Some(Insn::MovqXmmM64Mem8));
        assert_eq!(decode(0x0F7E4338, 24), None);
        // TEST m16,imm16 mod=00 [base] (66 F7 /0)。66 は実行側で剥がすため decode は F7 から。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xF7030202, 32), Some(Insn::TestM16ImmMemnd));
        // TEST m16,imm16 mod=01 [base+disp8] (66 F7 /0)。hexdump 0x5c8822 対応。
        // F7 45 08 02 04 は TESTW $0x402,[R13+0x8] (REX.B 剥がし済み)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xF745080204, 40), Some(Insn::TestM16ImmMem8));
        assert_eq!(decode(0xF745080204, 32), None);
        // TEST m32,imm32 mod=00 [base] (F7 /0)。F7 00 FD FF FF FF は testl $FFFFFFFD,(%rax).
        // tac 0x5b0ca8 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xF700FDFFFFFF, 48), Some(Insn::TestRm32ImmMemnd));
        assert_eq!(decode(0xF700FDFFFFFF, 40), None);
        assert_eq!(decode(0xF7030202, 24), None);
        // MOVHPS xmm,[base+disp8] (0F 16 mod=01)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F164338, 32), Some(Insn::MovhpsXmmM64Mem8));
        assert_eq!(decode(0x0F164338, 24), None);
        // MOVLPD xmm,[base] (66 0F 12 mod=00)。66 は実行側で剥がすため decode は 0F 12 から。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F120F, 24), Some(Insn::MovlpdXmmM64Memnd));
        assert_eq!(decode(0x0F120F, 16), None);
        // XORPS xmm,xmm reg-direct (0F 57 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F57C0, 24), Some(Insn::Xorps));
        assert_eq!(decode(0x0F57C0, 16), None);
        // PADDB xmm,xmm reg-direct (66 0F FC /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FFCC1, 24), Some(Insn::Paddb));
        assert_eq!(decode(0x0FFCC1, 16), None);
        // PCMPGTB xmm,xmm reg-direct (66 0F 64 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F64C6, 24), Some(Insn::Pcmpgtb));
        assert_eq!(decode(0x0F64C6, 16), None);
        // PANDN xmm,xmm reg-direct (66 0F DF /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FDFC7, 24), Some(Insn::Pandn));
        assert_eq!(decode(0x0FDFC7, 16), None);
        // CVTSI2SD xmm,r64 reg-direct (F2 REX.W 0F 2A /r)。F2/REX は実行側で剥がす。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F2AC0, 24), Some(Insn::Cvtsi2sdR64));
        assert_eq!(decode(0x0F2AC0, 16), None);
        // ADDSD xmm,xmm reg-direct (F2 0F 58 /r)。F2 は実行側で剥がす。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F58C8, 24), Some(Insn::Addsd));
        assert_eq!(decode(0x0F58C8, 16), None);
        // COMISD xmm,xmm reg-direct (66 0F 2F /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F2FC1, 24), Some(Insn::Comisd));
        assert_eq!(decode(0x0F2FC1, 16), None);
        // SUBSD xmm,xmm reg-direct (F2 0F 5C /r)。F2 は実行側で剥がす。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F5CC1, 24), Some(Insn::Subsd));
        assert_eq!(decode(0x0F5C0500000000, 56), Some(Insn::SubsdXmmM64Rip));
        assert_eq!(decode(0x0F5C9110000000, 56), Some(Insn::SubsdXmmM64Mem32));
        assert_eq!(decode(0x0F5C442410, 40), Some(Insn::SubsdXmmM64Sibd));
        // SUBSD xmm, [base+disp8] (F2 0F 5C mod=01)。ntpd 0x42c1ce の F2 0F 5C 40 08。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F5C4008, 32), Some(Insn::SubsdXmmM64Mem8));
        assert_eq!(decode(0x0F5C4008, 24), None);
        // ADDSD xmm, [base] / [base+disp8] (F2 0F 58)。ntpd 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F5808, 24), Some(Insn::AddsdXmmM64Memnd));
        assert_eq!(decode(0x0F584010, 32), Some(Insn::AddsdXmmM64Mem8));
        // SUBSD xmm, [base+index*scale+disp32] (F2 0F 5C SIB mod=10)。ntpd 0x42c207。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(
            decode(0x0F5C940780000000, 64),
            Some(Insn::SubsdXmmM64Sibd32)
        );
        assert_eq!(decode(0x0F5C940780000000, 56), None);
        assert_eq!(decode(0x0F5CC1, 16), None);
        // MULSD xmm,m64 RIP (F2 0F 59 05 + disp32)。F2 は実行側で剥がす。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F590500000000, 56), Some(Insn::MulsdXmmM64Rip));
        assert_eq!(decode(0x0F590500000000, 48), None);
        // MULSD xmm,m64 SIB+disp8 (F2 0F 59)。seq 0x49924a の 0F 59 44 24 08。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F59442408, 40), Some(Insn::MulsdXmmM64Sibd));
        assert_eq!(decode(0x0F590C24, 32), Some(Insn::MulsdM64Sib));
        assert_eq!(decode(0x0F599210000000, 56), Some(Insn::MulsdXmmM64Mem32));
        assert_eq!(decode(0x0F59442408, 32), None);
        // ADDSD xmm,m64 RIP (F2 0F 58 05 + disp32)。F2 は実行側で剥がす。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F580500000000, 56), Some(Insn::AddsdXmmM64Rip));
        assert_eq!(decode(0x0F589A10000000, 56), Some(Insn::AddsdXmmM64Mem32));
        assert_eq!(decode(0x0F51C0, 24), Some(Insn::Sqrtsd));
        assert_eq!(decode(0x0F5AC8, 24), Some(Insn::Cvtsd2ss));
        assert_eq!(decode(0x0F5A03, 24), Some(Insn::Cvtss2sdM32));
        assert_eq!(decode(0x0F580500000000, 48), None);
        // CVTTSD2SI r64,xmm reg-direct (F2 REX.W 0F 2C /r)。F2/REX は実行側で剥がす。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F2CC0, 24), Some(Insn::Cvttsd2siR64));
        assert_eq!(decode(0x0F2C0424, 32), Some(Insn::Cvttsd2siM64Sib));
        assert_eq!(decode(0x0F2CC0, 16), None);
        // AND m,imm8 SIB mod=01 no_index (83 /4 + SIB + disp8 + imm8)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x8364241000, 40), Some(Insn::AndRmImm8Sibd));
        assert_eq!(decode(0x8364241000, 32), None);
        // OR m,imm8 SIB mod=01 (83 /1 + SIB + disp8 + imm8)。4A 83 4C 23 08 01 は REX.W+X 付き。
        // REX は剥がし済みのため decode は 83 4C 23 08 01 から。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x834C230801, 40), Some(Insn::OrRmImm8Sibd));
        assert_eq!(decode(0x834C230801, 32), None);
        // ADD m,imm8 SIB mod=01 no_index (83 /0 + SIB + disp8 + imm8)。48 83 44 24 08 08 は REX.W 付き。
        // REX は剥がし済みのため decode は 83 44 24 08 08 から。test 0x5b1d4e 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x8344240808, 40), Some(Insn::AddRmImm8Sibd));
        assert_eq!(decode(0x8344240808, 32), None);
        // AND m,imm8 SIB mod=00 no_index (83 /4 + SIB + imm8)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x83242400, 32), Some(Insn::AndRmImm8Sib));
        assert_eq!(decode(0x83242400, 24), None);
        // AND m,imm8 SIB mod=00 [base+index*scale] (83 /4 + SIB + imm8)。
        // 83 24 88 00 は andl $0,(%rax,%rcx,4).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x83248800, 32), Some(Insn::AndRmImm8Sib));
        assert_eq!(decode(0x83248800, 24), None);
        // MOVZX r32,r16 reg-direct (0F B7 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FB7C3, 24), Some(Insn::MovzxR32R16));
        assert_eq!(decode(0x0FB7C300, 32), None);
        // BT r32,imm8 reg-direct (0F BA /4 ib)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FBAE31E, 32), Some(Insn::BtR32Imm));
        assert_eq!(decode(0x0FBAE31E, 24), None);
        // BT m32,imm8 SIB mod=00 (0F BA /4)。tar 0x488fa7 の 0F BA 24 24 09。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FBA242409, 40), Some(Insn::BtM32ImmSib));
        assert_eq!(decode(0x0FBA242409, 32), None);
        // BTS r32/r64,imm8 reg-direct (0F BA /5 ib)。REX.W で64ビット。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FBAEB34, 32), Some(Insn::BtsR32Imm));
        assert_eq!(decode(0x0FBAEB34, 24), None);
        // TEST m16,imm16 RIP (66 F7 05 + disp32 + imm16)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xF705000000003102, 64), Some(Insn::TestM16ImmRip));
        assert_eq!(decode(0xF705000000003102, 56), None);
        // TEST m32,imm32 RIP (F7 05 + disp32 + imm32)。ls 0x4963b6 の F7 05 FC DB 27 00 31 02 00 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(
            decode(0xF705FCDB270031020000, 80),
            Some(Insn::TestRm32ImmRip)
        );
        // SUB m,r SIB+disp8 (29 /r mod=01)。wc 0x49e1db の 29 44 24 78。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x29442478, 32), Some(Insn::SubMRSibd));
        // MOVAPS [sib], xmm (0F 29 mod=00)。od 0x49788f の 0F 29 14 24。
        // MOVAPS [sib+disp8], xmm (0F 29 mod=01)。sed 0x400d19 の 0F 29 44 24 D8。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F291424, 32), Some(Insn::MovapsStoreSib));
        assert_eq!(decode(0x0F294424D8, 40), Some(Insn::MovapsStoreSibd));
        // OR m,r SIB+disp8 (09 /r mod=01)。sed 0x400d55 の 09 4C C4 D8。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x094CC4D8, 32), Some(Insn::OrM32R32Sibd));
        // OR r, [sib+disp8] (0B /r mod=01)。sed 0x4c9424 の 0B 44 24 18。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0B442418, 32), Some(Insn::OrRSibd));
        // INC m32 SIB mod=00 (FF /0)。sed 0x4ca2c7 の FF 04 91。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF0491, 24), Some(Insn::IncRmSib));
        // DEC m32 SIB mod=00 (FF /1)。xxd 0x4b2bee の FF 0C 24。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF0C24, 24), Some(Insn::DecRmSib));
        // CMP m8, r8 RIP (38 /r mod=00 rm=101)。grep 0x4aec6d の 38 35 C4 4B 26 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x3835C44B2600, 48), Some(Insn::CmpM8R8Rip));
        // FLDS RIP (D9 /0)。seq 0x402335 の D9 05 2D 89 0E 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xD9052D890E00, 48), Some(Insn::FldM32Rip));
        // FSTP ST(0) (DD D8)。seq 0x4024ee。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDDD8, 16), Some(Insn::FstpSt));
        // FILD m32 SIB+disp8 (DB /0)。seq 0x4018bc の DB 44 24 20。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDB442420, 32), Some(Insn::FildM32Sibd));
        // FILD m64 SIB (DF /5)。seq 0x4018c4 の DF 2C 24。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDF2C24, 24), Some(Insn::FildM64Sib));
        // FMULP ST(1) (DE C9)。seq 0x4018c7。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDEC9, 16), Some(Insn::FmulpSt));
        // FSUBP ST(i) (DE E8+i)。seq 0x4d0c51 の DE E9。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDEE9, 16), Some(Insn::FsubpSt));
        // FSTP m64 SIB+disp8 (DD /3)。seq 0x4d3169 の DD 5C 24 08。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDD5C2408, 32), Some(Insn::FstpM64Sibd));
        // FLDL (%rax) (DD /0)。seq 0x4d0723 の DD 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDD00, 16), Some(Insn::FldM64Memnd));
        assert_eq!(decode(0xDD0424, 24), Some(Insn::FldM64Sib));
        assert_eq!(decode(0x813C2400200725, 56), Some(Insn::CmpRm32ImmSib));
        // FSTP m80 (%rdi) (DB /7)。seq 0x4d0725 の DB 3F。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDB3F, 16), Some(Insn::FstpM80Memnd));
        // PUSH m64 SIB+disp8 (FF /6)。seq 0x4d1a81 の FF 74 24 68。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF742468, 32), Some(Insn::PushRmSibd));
        assert_eq!(decode(0xFFB42410010000, 56), Some(Insn::PushRmSibd32));
        // FLD m80 SIB+disp32 (DB /5)。seq 0x4d0853 の DB AC 24 80 1D 00 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDBAC24801D0000, 56), Some(Insn::FldM80Sibd32));
        // FLD ST(0) (D9 C0)。seq 0x4d0867。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xD9C0, 16), Some(Insn::FldSt));
        // FSTP m80 SIB (DB /7)。seq 0x4d0869 の DB 3C 24。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDB3C24, 24), Some(Insn::FstpM80Sib));
        // FSTP m80 SIB+disp32 (DB /7)。seq 0x4d0874 の DB BC 24 80 1D 00 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDBBC24801D0000, 56), Some(Insn::FstpM80Sibd32));
        // FLD m80 SIB+disp8 (DB /5)。seq 0x4d7466 の DB 6C 24 20。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xDB6C2420, 32), Some(Insn::FldM80Sibd));
        // OR m8, r8 SIB+disp8 (08 /r mod=01)。sed 0x4a87dd の 08 44 24 2F。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0844242F, 32), Some(Insn::OrM8R8Sibd));
        assert_eq!(decode(0x08050A100000, 48), Some(Insn::OrM8R8Rip));
        assert_eq!(decode(0x084318, 24), Some(Insn::OrM8R8Mem8));
        // OR [base+disp32], r8 (08 /r mod=10)。udhcpc 0x44426d の 08 B0 F0 3B 71 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x08B0F03B7100, 48), Some(Insn::OrM8R8Mem32));
        assert_eq!(decode(0x08B0F03B7100, 40), None);
        assert_eq!(decode(0x0F2A442408, 40), Some(Insn::Cvtsi2sdM32Sibd));
        assert_eq!(decode(0x0F2A0C24, 32), Some(Insn::Cvtsi2sdM32Sib));
        // OR m32,imm32 SIB mod=00 (81 /1)。awk 0x4a4354 の 81 0C 24 00 04 00 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x810C2400040000, 56), Some(Insn::OrRm32ImmSib));
        // OR m,imm8 SIB mod=00 (83 /1)。awk 0x4a1704 の 83 0C 24 01。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x830C2401, 32), Some(Insn::OrRmImm8Sib));
        // TEST r,m SIB mod=00 (85 /r)。awk 0x4a1c82 の 85 34 24。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x853424, 24), Some(Insn::TestRSib));
        // CMOVNE r,m64 SIB+disp8 no_index (0F 45 mod=01)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F45442450, 40), Some(Insn::CmovneR64Sibd));
        assert_eq!(decode(0x0F45442450, 32), None);
        // CMOVGE r32, [SIB+disp8] (0F 4D)。seq 0x4d137a の 0F 4D 44 24 10。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F4D442410, 40), Some(Insn::CmovgeR32Sibd));
        assert_eq!(decode(0x0F4D442410, 32), None);
        // CMOVL r32, [SIB] mod=00 no_index (0F 4C)。cut 0x492257 の 44 0F 4C 14 24。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F4C1424, 32), Some(Insn::CmovlR32Sib));
        // CMOVS (%rsp), %ecx。sed 0x4c9eb0 の 0F 48 0C 24。
        assert_eq!(decode(0x0F480C24, 32), Some(Insn::CmovsR32Sib));
        // CMOVNE 0x30(%rbx), %rax。ed 0x4b5cd8 の 0F 45 43 30。
        assert_eq!(decode(0x0F454330, 32), Some(Insn::CmovneMem8));
        assert_eq!(decode(0x0F4C1424, 24), None);
        // IMUL r,m32 SIB+disp8 (0F AF mod=01)。hexdump 0x5c8ca2 対応。
        // 0F AF 6C 24 14 は imul ebp,[r12+0x14] (REX.B 剥がし済み)。
        // 下位32は ImulRMem8 に一致するため否定は24で行う。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FAF6C2414, 40), Some(Insn::ImulRSibd));
        assert_eq!(decode(0x0FAF049500200000, 64), Some(Insn::ImulRSibabs));
        assert_eq!(decode(0x0FAF6C2414, 24), None);
        // XOR r/m8,r8 reg-direct (30 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x30C0, 16), Some(Insn::XorM8R8));
        assert_eq!(decode(0x30C0, 8), None);
        // AND r/m8,r8 reg-direct (20 /r)。
        assert_eq!(decode(0x20C7, 16), Some(Insn::AndM8R8));
        assert_eq!(decode(0x20C7, 8), None);
        // XADD r32,[base] (0F C1 mod=00)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FC103, 24), Some(Insn::XaddR32Memnd));
        assert_eq!(decode(0x0FC103, 16), None);
        assert_eq!(decode(0x0FC10500000000, 56), Some(Insn::XaddR32Rip));
        assert_eq!(decode(0x0FA5C8, 24), Some(Insn::ShldR32Cl));
        // SHRD r/m32,r32,CL (0F AD /r mod=11)。seq 10 の停止点 0x4c4425 (4C 0F AD C0 は REX 剥がし済み) に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FADC0, 24), Some(Insn::ShrdR32Cl));
        assert_eq!(decode(0x0FADC0, 16), None);
        // NOPL [base+disp32] (0F 1F mod=10)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F1F8000000000, 56), Some(Insn::NoplMem32));
        assert_eq!(decode(0x0F1F8000000000, 48), None);
        // NOPL [base+disp8] (0F 1F mod=01)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F1F4000, 32), Some(Insn::NoplMem8));
        assert_eq!(decode(0x0F1F4000, 24), None);
        // CMPB [base],imm8 SIB mod=00 no_index (80 /7 + SIB + imm8)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x803C2443, 32), Some(Insn::CmpRm8ImmSib));
        assert_eq!(decode(0x803C2443, 24), None);
        // CMPB [base+index*scale],imm8 SIB mod=00 indexed (80 /7)。grep 0x43e0e4 対応。
        // 80 3C 13 00 は CMPB $0x00,(%rbx,%rdx).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x803C1300, 32), Some(Insn::CmpRm8ImmSib));
        assert_eq!(decode(0x803C1300, 24), None);
        // MOVB [base+disp32],imm8 (C6 /0 mod=10)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xC68550FBFFFF20, 56), Some(Insn::MovRm8ImmMem32));
        assert_eq!(decode(0xC68550FBFFFF20, 48), None);
        // SUB r,m32 SIB+disp8 no_index (2B mod=01)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x2B442408, 32), Some(Insn::SubRSibd));
        assert_eq!(decode(0x2B442408, 24), None);
        // SUB r,m32 SIB+disp8 [base+index*scale+disp8] (2B mod=01)。
        // 2B 44 B0 50 は subl 0x50(%rax,%rsi,4),%eax.
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x2B44B050, 32), Some(Insn::SubRSibd));
        assert_eq!(decode(0x2B44B050, 24), None);
        // ORB [base+index*scale+disp8],imm8 (80 /1 SIB mod=01)。seq の停止点 0x45b828 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x804C04F800, 40), Some(Insn::OrRm8ImmSibd));
        assert_eq!(decode(0x804C04F800, 32), None);
        // OR r8,m8 SIB mod=01 (0A /r)。head の停止点 0x5a96cc に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0A44240A, 32), Some(Insn::OrR8M8Sibd));
        assert_eq!(decode(0x0A842410000000, 56), Some(Insn::OrR8M8Sibd32));
        assert_eq!(decode(0x0A71FF, 24), Some(Insn::OrR8M8Mem8));
        assert_eq!(decode(0x0A44240A, 24), None);
        // OR r8,m8 RIP (0A 05 + disp32)。find 0x5c44a7 対応。
        // 0A 05 F5 E3 0A 00 は OR AL,[RIP+0xAE3F5].
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0A05F5E30A00, 48), Some(Insn::OrR8M8Rip));
        assert_eq!(decode(0x0A05F5E30A00, 32), None);
        // OR r8,r/m8 reg-direct (0A /r mod=11)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0AC0, 16), Some(Insn::OrR8R8));
        assert_eq!(decode(0x0AC0, 8), None);
        // SHR r/m8,imm8 (C0 /5 mod=11)。head の停止点 0x4c9097 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xC0E805, 24), Some(Insn::ShrRm8Imm8));
        assert_eq!(decode(0xC0E805, 8), None);
        // SHR r/m8,1 (D0 /5 mod=11)。sed の停止点 0x5bdd7d (41 D0 ED は REX.B 剥がし済み) に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xD0ED, 16), Some(Insn::ShrRm81));
        assert_eq!(decode(0xD0ED, 8), None);
        // MOVB [base+index*scale+disp8],imm8 (C6 /0 SIB mod=01)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xC64428FE3A, 40), Some(Insn::MovRm8ImmSibd));
        assert_eq!(decode(0xC64428FE3A, 32), None);
        // MOVB [base+index*scale],imm8 (C6 /0 SIB mod=00)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xC604163A, 32), Some(Insn::MovRm8ImmSib));
        assert_eq!(decode(0xC604163A, 24), None);
        // ADD r,m SIB+disp8 no_index (03 mod=01)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x03442418, 32), Some(Insn::AddRSibd));
        assert_eq!(decode(0x03442418, 24), None);
        // ADD r,m SIB+disp8 indexed (03 mod=01)。03 44 B4 28 は ADD EAX,[RSP+RSI*4+0x28].
        // sha1sum 0x5cab68 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0344B428, 32), Some(Insn::AddRSibd));
        assert_eq!(decode(0x0344B428, 24), None);
        // MOVSX r32,m8 RIP (0F BE 05 + disp32)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FBE0500000000, 56), Some(Insn::MovsxR32M8Rip));
        assert_eq!(decode(0x0FBE0500000000, 48), None);
        // MOVZX r32,m16 mod=01 [base+disp8] (0F B7 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FB75610, 32), Some(Insn::MovzxR32M16Mem8));
        assert_eq!(decode(0x0FB75610, 24), None);
        // MOVZX r32,m16 mod=00 [base] (0F B7 /r)。ls -l 0x4824c4 対応。
        // 0F B7 0E は movzwl (%rsi),%ecx.
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FB70E, 24), Some(Insn::MovzxR32M16Memnd));
        assert_eq!(decode(0x0FB70E, 32), None);
        // MOVAPS [base+disp32],xmm (0F 29 mod=10)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F2985E0FEFFFF, 56), Some(Insn::MovapsStoreMem32));
        // 下位48ビット 29 85 E0 FE FF FF は SUB [rbp+disp32], eax。
        assert_eq!(decode(0x0F2985E0FEFFFF, 48), Some(Insn::SubM32R32Mem32));
        // OR m32,r32 SIB+disp32 (09 /r SIB mod=10)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0994B008080000, 56), Some(Insn::OrM32R32Sibd32));
        assert_eq!(decode(0x0994B008080000, 48), None);
        // OR m32,r32 SIB [base+index*scale] (09 /r SIB mod=00)。
        // 09 3C B4 は orl %edi,(%rsp,%rsi,4).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x093CB4, 24), Some(Insn::OrM32R32Sib));
        assert_eq!(decode(0x093CB4, 8), None);
        // CMP r,m SIB mod=00 [base+index*scale] (3B /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x3B0407, 24), Some(Insn::CmpRSib));
        assert_eq!(decode(0x3B0407, 16), None);
        // CMP r,m SIB mod=01 [base+index*scale+disp8] (3B /r)。
        // 3B 4C 24 14 は cmpl 0x14(%rsp),%ecx.
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x3B4C2414, 32), Some(Insn::CmpRSibd));
        assert_eq!(decode(0x3B4C2414, 24), None);
        // TEST r,m SIB mod=01 [base+index*scale+disp8] (85 /r)。wc の停止点 0x5b3696 に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x8544241C, 32), Some(Insn::TestRSibd));
        assert_eq!(decode(0x8544241C, 24), None);
        // TEST r,m SIB+disp32 (85 /r mod=10 rm=100)。grep 0x43d250 対応。
        // 85 94 15 A8 00 00 00 は test [r13+r10+0xA8],edx (REX 剥がし済み).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x859415A8000000, 56), Some(Insn::TestRSibd32));
        assert_eq!(decode(0x859415A8000000, 48), None);
        // SUB m32,r32 mod=01 [base+disp8] (29 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x296DA0, 24), Some(Insn::SubM32R32Mem8));
        assert_eq!(decode(0x296DA0, 16), None);
        // MOV [base+index*scale],r8 SIB mod=00 (88 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x881407, 24), Some(Insn::MovM8R8Sib));
        // 16ビット切り詰めは SIB バイト不足で None（0x1407 だと adc al,imm8 と解読される）。
        assert_eq!(decode(0x8814, 16), None);
        assert_eq!(decode(0x88B41400000000, 56), Some(Insn::MovM8R8Sibd32));
        // MOV [base+index*scale+disp8],r8 SIB mod=01 (88 /r)。88 44 31 FF は [RCX+RSI-1],AL.
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x884431FF, 32), Some(Insn::MovM8R8Sibd));
        assert_eq!(decode(0x884431FF, 24), None);
        // INC m32 [base] (FF /0 mod=00)。FF 03 は incl (%rbx).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF03, 16), Some(Insn::IncRmMemnd));
        assert_eq!(decode(0xFF03, 24), None);
        // CALL m32 [base] (FF /2 mod=00)。FF 17 は call (%rdi)。REX.B 剥がし済み 41 FF 17 は call (%r15).
        // find -name 0x5c3479 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF17, 16), Some(Insn::CallRMemnd));
        assert_eq!(decode(0xFF17, 8), None);
        // INC m32 [base+index*scale+disp8] (FF /0 SIB mod=01)。FF 44 97 FC は incl -4(%rdi,%rdx,4).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF4497FC, 32), Some(Insn::IncRmSibd));
        assert_eq!(decode(0xFF4497FC, 24), None);
        // DEC m32 [base+index*scale+disp8] (FF /1 SIB mod=01)。FF 4C 24 0C は decl 0x0C(%rsp).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF4C240C, 32), Some(Insn::DecRmSibd));
        assert_eq!(decode(0xFF4C240C, 24), None);
        // INC m32 [base+disp8] (FF /0 mod=01、SIBなし)。FF 43 2C は incl 0x2C(%rbx).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF432C, 24), Some(Insn::IncRmMem8));
        assert_eq!(decode(0xFF432C, 16), None);
        // DEC m32 [base+disp8] (FF /1 mod=01、SIBなし)。FF 4B 2C は decl 0x2C(%rbx).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF4B2C, 24), Some(Insn::DecRmMem8));
        assert_eq!(decode(0xFF4B2C, 16), None);
        // INC m32 [RIP+disp32] (FF /0 mod=00 rm=101)。FF 05 DE 4B 0B 00 は incl 0xb4bde(%rip).
        // sed 0x5bdcc0 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF05DE4B0B00, 48), Some(Insn::IncRmRip));
        assert_eq!(decode(0xFF05DE4B0B00, 32), None);
        // DEC m32 [RIP+disp32] (FF /1 mod=00 rm=101)。FF 0D A7 A8 0C 00 は decl 0xca8a7(%rip).
        // du -s 0x5a7fe7 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF0DA7A80C00, 48), Some(Insn::DecRmRip));
        assert_eq!(decode(0xFF0DA7A80C00, 32), None);
        // ADD m32,r32 SIB+disp8 (01 /r SIB mod=01)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x016C2418, 32), Some(Insn::AddM32R32Sibd));
        assert_eq!(decode(0x016C2418, 24), None);
        // CMP m,imm8 SIB mod=00 no_index (83 /7 + SIB + imm8)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x833C2400, 32), Some(Insn::CmpRmImm8Sib));
        assert_eq!(decode(0x833C2400, 24), None);
        // CMP m,imm8 SIB mod=00 [base+index*scale] (83 /7 + SIB + imm8)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x833CD300, 32), Some(Insn::CmpRmImm8Sib));
        assert_eq!(decode(0x833CD300, 24), None);
        // TEST r,m mod=01 [base+disp8] (85 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x857804, 24), Some(Insn::TestRMem8));
        assert_eq!(decode(0x857804, 32), None);
        // TEST r, [base+disp32] (85 /r mod=10)。hush 0x45e8d9 の 85 91 D4 00 00 00。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x8591D4000000, 48), Some(Insn::TestRMem32));
        assert_eq!(decode(0x8591D4000000, 40), None);
        // OR m32,imm32 mod=00 [base] (81 /1)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x810F0C240000, 48), Some(Insn::OrRm32ImmMemnd));
        assert_eq!(decode(0x810F0C240000, 40), None);
        // OR AL,imm8 (0C ib)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0C80, 16), Some(Insn::OrAlImm));
        assert_eq!(decode(0x0C80, 8), None);
        // CALL [base+index*scale+disp8] (FF /2 SIB mod=01)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF542448, 32), Some(Insn::CallRSibd));
        assert_eq!(decode(0xFF542448, 24), None);
        // CALL [base+index*scale+disp32] (FF /2 SIB mod=10)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0xFF942480000000, 56), Some(Insn::CallRSibd32));
        assert_eq!(decode(0xFF942480000000, 48), None);
        // OR r/m8,r8 reg-direct (08 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x08D0, 16), Some(Insn::OrM8R8));
        assert_eq!(decode(0x08D0, 8), None);
        // AND r8,m8 mod=10 [base+disp32] (22 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x228540FBFFFF, 48), Some(Insn::AndR8M8Mem32));
        assert_eq!(decode(0x228540FBFFFF, 40), None);
        // CMPB [base+disp32],imm8 (80 /7 mod=10)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x80BD50FBFFFF20, 56), Some(Insn::CmpRm8ImmMem32));
        assert_eq!(decode(0x80BD50FBFFFF20, 48), None);
        // CMP m32,r32 SIB+disp8 no_index (39 mod=01)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        // 39 84 24 88 00 00 00: CMP m64, r64 SIB+disp32。true 0x4bed0c 対応。
        // Ref: SPEC-X86-INTEL-SDM.
        assert_eq!(decode(0x39842488000000, 56), Some(Insn::CmpM32R32Sibd32));
        assert_eq!(decode(0x39842488000000, 32), None);
        assert_eq!(decode(0x39542414, 32), Some(Insn::CmpM32R32Sibd));
        assert_eq!(decode(0x39542414, 24), None);
        // MOVSX r32,m8 mod=01 [base+disp8] (0F BE /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FBE7101, 32), Some(Insn::MovsxR32M8Mem8));
        assert_eq!(decode(0x0FBE7101, 24), None);
        // ADD m16,imm8 SIB mod=00 (66 83 /0)。66 は実行側で剥がす。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x83045101, 32), Some(Insn::AddM16ImmSib));
        assert_eq!(decode(0x83045101, 24), None);
        // CMP m32,imm8 SIB mod=01 no_index (83 /7 + SIB + disp8 + imm8)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        // 83 BC 24 D8 00 00 00 00: CMP m64,imm8 SIB+disp32。true 0x4bed16 対応。
        // Ref: SPEC-X86-INTEL-SDM.
        assert_eq!(decode(0x83BC24D800000000, 64), Some(Insn::CmpRmImm8Sibd32));
        assert_eq!(decode(0x83BC24D800000000, 56), None);
        assert_eq!(decode(0x837C241400, 40), Some(Insn::CmpRmImm8Sibd));
        assert_eq!(decode(0x837C241400, 32), None);
        // CMP m64,imm8 SIB+disp8 indexed (83 /7 + SIB + disp8 + imm8)。48 83 7C C1 F8 00 は REX 剥がし済み。
        // seq 10 の停止点 0x45bbd8 対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x837CC1F800, 40), Some(Insn::CmpRmImm8Sibd));
        assert_eq!(decode(0x837CC1F800, 32), None);
        // SETE m8 mod=10 [base+disp32] (0F 94 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F94850BFBFFFF, 56), Some(Insn::SeteM8Mem32));
        assert_eq!(decode(0x0F940509100000, 56), Some(Insn::SeteM8Rip));
        assert_eq!(decode(0x0F94850BFBFFFF, 48), None);
        // SETE m8 mod=01 [base+disp8] (0F 94 /r)。grep 0x442245 対応。
        // 0F 94 45 97 は SETE -0x69(%rbp).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F944597, 32), Some(Insn::SeteM8Mem8));
        assert_eq!(decode(0x0F944597, 24), None);
        // SETNE m8 mod=10 [base+disp32] (0F 95 /r)。grep 0x43ddc1 対応。
        // 0F 95 85 C0 FD FF FF は SETNE -0x240(%rbp).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F9585C0FDFFFF, 56), Some(Insn::SetneM8Mem32));
        assert_eq!(decode(0x0F9585C0FDFFFF, 48), None);
        // SETLE m8 mod=10 [base+disp32] (0F 9E /r)。grep 0x43e091 対応。
        // 0F 9E 85 73 FD FF FF は SETLE -0x28D(%rbp).
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F9E8573FDFFFF, 56), Some(Insn::SetleM8Mem32));
        assert_eq!(decode(0x0F9E8573FDFFFF, 48), None);
        // SETNE m8 SIB+disp8 (0F 95 SIB mod=01)。ls -l 0x42a294 対応。
        // 0F 95 44 F0 06 は [RAX+RSI*8+0x06].
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F9544F006, 40), Some(Insn::SetneM8Sibd));
        assert_eq!(decode(0x0F9544F006, 32), None);
        // SETE m8 SIB+disp8 (0F 94 SIB mod=01)。df 0x5a797e 対応。
        // 0F 94 44 24 1F は SETE [RSP+0x1F] (no_index)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0F9444241F, 40), Some(Insn::SeteM8Sibd));
        assert_eq!(decode(0x0F9444241F, 32), None);
        // SUB r/m8,r8 reg-direct (28 /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x28D1, 16), Some(Insn::SubM8R8));
        assert_eq!(decode(0x28D1, 8), None);
        // MOVSX r,m8 mod=00 [base] (0F BE /r)。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FBE13, 24), Some(Insn::MovsxR32M8Memnd));
        assert_eq!(decode(0x0FBE13, 16), None);
        // MOVSX r32,m8 SIB mod=01 [base+index*scale+disp8] (0F BE)。wc の停止点 0x5b385a に対応。
        // Ref: SPEC-X86-INTEL-SDM (v093).
        assert_eq!(decode(0x0FBE7C241B, 40), Some(Insn::MovsxR32M8Sibd));
        assert_eq!(decode(0x0FBE8424FA000000, 64), Some(Insn::MovsxR32M8Sibd32));
        assert_eq!(decode(0x817C240CFF000000, 64), Some(Insn::CmpRm32ImmSibd));
        assert_eq!(decode(0x0FBE7C241B, 32), None);
    }

    #[test]
    fn cpu_models() {
        assert!(FEATURES.contains(&"i386"));
        assert!(MODELS.contains(&"generic32"));
    }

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
        // 埋め込み broadcast は AVX512VL の xmm/ymm 形でもアーキテクチャ上
        // 有効(gas も {1to8}/{1to4} を受理する)。b=1 のメモリ形で L'L!=2 は
        // #UD ではない — このバイト列は xmm 幅の vaddps broadcast で、
        // avx512vl があれば decode できる。旧テストの期待は誤りだった。
        let d = decode_map(&[0x62, 0xF1, 0x6C, 0x18, 0x58, 0x48, 0x11], modes, fvl).unwrap();
        assert_eq!(d.insn, Insn::VaddpsXvHvWv);
        assert!(d.evex_b && d.evex_ll == 0);
        // broadcast の disp8 倍率は要素幅(4)。disp8=0x11 -> 0x44。
        assert_eq!(d.disp, 0x44);
        // full-mem タプルの disp8 はベクタ幅スケール(62d7e684 の根本原因修正 —
        // 要素幅を掛けると圧縮変位が誤スケールする)。同じオフセット 0x40 が
        // 幅ごとに違う disp8 に圧縮される: zmm は 1×64、ymm は 2×32、xmm は 4×16。
        let d = decode_map(&[0x62, 0xF1, 0x7E, 0x48, 0x6F, 0x40, 0x01], modes, f512).unwrap();
        assert_eq!(d.disp, 0x40, "zmm full-mem: disp8=1 x 64");
        let d = decode_map(&[0x62, 0xF1, 0x7E, 0x28, 0x6F, 0x48, 0x02], modes, fvl).unwrap();
        assert_eq!(d.disp, 0x40, "ymm full-mem: disp8=2 x 32");
        let d = decode_map(&[0x62, 0xF1, 0x7E, 0x08, 0x6F, 0x50, 0x04], modes, fvl).unwrap();
        assert_eq!(d.disp, 0x40, "xmm full-mem: disp8=4 x 16");
        // ktestw(0F.99)は decode 死亡の根治対象だった(62d7e684) —
        // glibc/Rust core の EVEX 文字列ルーチンが使う。decode できること。
        // ktest は VEX 接頭辞の命令なので AVX feature が要る。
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

    #[test]
    fn cpuid_leaf_regs() {
        // CPUID テーブル導出。MWAITX = 8000_0001:ECX[29]、
        // CLZERO/RDPRU = 8000_0008:EBX[0]/EBX[4]。
        let feats: std::collections::BTreeSet<String> = [
            "clzero",
            "rdpru",
            "mwaitx",
            "sha512",
            "sm3",
            "sm4",
            "raoint",
            "cmpccxadd",
            "movrs",
            "avxneconvert",
            "user_msr",
            "amx_tile",
            "amx_int8",
            "amx_bf16",
            "amx_fp16",
            "amx_complex",
            "amx_movrs",
            "amx_avx512",
            "via_padlock_rng",
            "via_padlock_rng_en",
            "apx",
            "xsave",
            "xsaveopt",
            "xsavec",
            "avx",
            "avx512f",
            "avx10",
            "avx10_2",
            "avx10_3",
            "avx10_v1_aux",
            "avx10_v2_aux",
            "avx10_bmm",
            "avx10_vpmldsabflydq",
            "amx_tile",
            "ace",
            "ace_v2",
            "ace_op_fp16",
            "ace_op_fp32",
            "ace_op_fp64",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let tbl = cpuid::derive(&feats, &Default::default());
        assert_eq!(tbl[6][0], 1, "leaf 7 max subleaf");
        assert_eq!(tbl[7][0] & 0b1111, 0b1111, "sha512/sm3/sm4/raoint");
        assert_eq!(tbl[7][0] & (1 << 7), 1 << 7, "cmpccxadd");
        assert_eq!(tbl[7][0] & (1 << 31), 1 << 31, "movrs");
        assert_eq!(tbl[7][3] & (1 << 5), 1 << 5, "avxneconvert");
        assert_eq!(tbl[7][3] & (1 << 15), 1 << 15, "user_msr");
        assert_eq!(tbl[8][0] & 0x1e_00e7, 0x1e_00e7, "leaf d xcr0 components");
        assert_eq!(tbl[8][1], 0x2b80, "leaf d xsave max size");
        assert_eq!(tbl[9], [3, 11008, 0, 0], "leaf d xsaveopt/xsavec");
        assert_eq!(tbl[11], [0x40, 0x440, 0, 0], "leaf d opmask component");
        assert_eq!(tbl[12], [0x200, 0x480, 0, 0], "leaf d zmm_hi256 component");
        assert_eq!(tbl[13], [0x400, 0x680, 0, 0], "leaf d hi16_zmm component");
        assert_eq!(tbl[14], [8, 0xa80, 0, 0], "leaf d pkru component");
        assert_eq!(tbl[15], [0x40, 0xac0, 2, 0], "leaf d xtilecfg component");
        assert_eq!(tbl[16], [0x2000, 0xb00, 2, 0], "leaf d xtiledata component");
        assert_eq!(tbl[17], [0x80, 0x3c0, 2, 0], "leaf d apx egpr component");
        assert_eq!(tbl[18][0], 2, "leaf 1d max palette");
        assert_eq!(tbl[19][0], 0x0400_2000, "leaf 1d tile geometry eax");
        assert_eq!(tbl[19][1], 0x0008_0040, "leaf 1d tile geometry ebx");
        assert_eq!(tbl[19][2], 0x10, "leaf 1d max rows");
        assert_eq!(tbl[20][1], 16 | (64 << 8), "leaf 1e tmul shape");
        assert_eq!(
            tbl[21][0] & 0x18f,
            0x18f,
            "leaf 1e amx mirrors+avx512+movrs"
        );
        // LEAF_IDS 順: index 12 = 0x8000_0001、index 13 = 0x8000_0008。
        assert_eq!(tbl[23][2] & (1 << 29), 1 << 29, "mwaitx");
        assert_eq!(tbl[24][1] & 0b1_0001, 0b1_0001, "clzero+rdpru");
        assert_eq!(tbl[24][0], 0x3020, "addr size");
        assert_eq!(tbl[25][0], 0xC000_0001, "via max leaf");
        assert_eq!(tbl[26][3] & 0xC, 0xC, "padlock present+enabled");
        assert_eq!(tbl[0][0], 0x24, "max basic leaf");
        assert_eq!(tbl[7][3] & (1 << 19), 1 << 19, "leaf7 avx10");
        assert_eq!(tbl[27], [1, 0x7_0003, 0, 0], "leaf24 avx10 version");
        assert_eq!(tbl[28], [0, 0, 0x8E, 0], "leaf24 aux bits");
        assert_eq!(tbl[29], [2 | 0x7_0000, 0, 0, 0], "leaf1d ace palette");
        assert_eq!(tbl[30], [0x80, 0x2b00, 2, 0], "leaf d scaledata component");
        assert_eq!(tbl[2], [0x21, 0x01c0_003f, 63, 0], "leaf4 l1d");
        assert_eq!(tbl[5], [0x63, 0x03c0_003f, 32767, 0], "leaf4 l3");
        assert_eq!(tbl[31], [1, 100, 24_000_000, 0], "leaf15 frequency");
        assert_eq!(tbl[32], [2400, 2400, 0, 0], "leaf16 frequency");
        assert_eq!(tbl[33], [0, 1, 0x100, 0], "leaf1f smt topology");
        assert_eq!(tbl[34], [0, 1, 0x102, 0], "leaf1f core topology");
        // フィーチャーなしではビットは立たない。
        let empty = std::collections::BTreeSet::new();
        let tbl = cpuid::derive(&empty, &Default::default());
        assert_eq!(tbl[22][2] & (1 << 29), 0);
        assert_eq!(tbl[23][1], 0);
        assert_eq!(tbl[17], [0; 4]);
        assert_eq!(tbl[29], [0; 4]);
        assert_eq!(tbl[28], [0; 4]);
        assert_eq!(tbl[26], [0; 4]);
        assert_eq!(tbl[27], [0; 4]);
        assert_eq!(tbl[28], [0; 4]);
        assert_eq!(tbl[29], [0; 4]);
    }

    #[test]
    fn generation_gates() {
        // 世代ゲート（A0）。実モードの modes = o16/a16 = 0。
        let sel = model_feats;
        let m16 = 0u32;
        // INVD/WBINVD/INVLPG は i486 以降。386 では #UD 側。
        for op in [0x08u8, 0x09] {
            assert!(decode_map(&[0x0F, op], m16, sel("i386")).is_none());
            assert!(decode_map(&[0x0F, op], m16, sel("i486")).is_some());
        }
        // F3 0F 09 は WBNOINVD、無印・66・F2 は WBINVD。
        assert_eq!(
            decode_map(&[0xF3, 0x0F, 0x09], m16, sel("i486")).map(|d| d.insn),
            Some(Insn::Wbnoinvd)
        );
        for pfx in [&[][..], &[0x66][..], &[0xF2][..]] {
            let mut b = pfx.to_vec();
            b.extend([0x0F, 0x09]);
            assert_eq!(
                decode_map(&b, m16, sel("i486")).map(|d| d.insn),
                Some(Insn::Wbinvd)
            );
        }
        assert!(decode_map(&[0x0F, 0x01, 0x38], m16, sel("i386")).is_none());
        assert!(decode_map(&[0x0F, 0x01, 0x38], m16, sel("i486")).is_some());
        // XSTORE は enabled ビット付きの VIA/Zhaoxin PadLock RNG
        // 命令。present だけまたは通常 Intel/AMD モデルでは #UD。
        let m64 = MODE_M64 | (MODE_OPD_O32 << MODE_OPD_SHIFT) | (MODE_ADR_A64 << MODE_ADR_SHIFT);
        assert!(decode_map(&[0x0F, 0xA7, 0xC0], m64, sel("x86_64")).is_none());
        assert!(decode_map(&[0x0F, 0xA7, 0xC0], m64, 0).is_none());
        let enabled = FEAT_VIA_PADLOCK_RNG_EN;
        assert_eq!(
            decode_map(&[0x0F, 0xA7, 0xC0], m64, enabled).unwrap().insn,
            Insn::Xstore
        );
        // 0F: 8088/186 では POP CS、286 以降は副表。
        assert_eq!(
            decode_map(&[0x0F], m16, sel("i8088")).map(|d| d.insn),
            Some(Insn::PopCs)
        );
        assert_eq!(
            decode_map(&[0x0F], m16, sel("i186")).map(|d| d.insn),
            Some(Insn::PopCs)
        );
        assert_eq!(
            decode_map(&[0x0F, 0x01, 0xE0], m16, sel("i286")).map(|d| d.insn),
            Some(Insn::SmswEw)
        );
        // 0x82: 8086-386EX の 0x80 別名（SST 80286/80386 実測）。
        assert!(decode_map(&[0x82, 0xC0, 0x05], m16, sel("i8088")).is_some());
        assert!(decode_map(&[0x82, 0xC0, 0x05], m16, sel("i186")).is_some());
        assert!(decode_map(&[0x82, 0xC0, 0x05], m16, sel("i286")).is_some());
        assert!(decode_map(&[0x82, 0xC0, 0x05], m16, sel("i386")).is_some());
        // 80186 系: PUSH imm / INS / OUTS / PUSHA / ENTER / BOUND。
        for prog in [
            &[0x6A, 0x05][..],
            &[0x68, 0x34, 0x12][..],
            &[0x6C][..],
            &[0x6D][..],
            &[0x6E][..],
            &[0x6F][..],
            &[0x60][..],
            &[0x61][..],
            &[0x62, 0x00][..],
            &[0xC8, 0x00, 0x00, 0x00][..],
            &[0xC9][..],
            &[0xC0, 0xC0, 0x02][..],
        ] {
            assert!(
                decode_map(prog, m16, sel("i186")).is_some(),
                "i186 で解読できない: {prog:02x?}"
            );
            assert!(
                decode_map(prog, m16, sel("i8088")).is_none(),
                "i8088 で解読してしまう: {prog:02x?}"
            );
        }
        // SMSW/LMSW は 286 実モードのみ。
        assert_eq!(
            decode_map(&[0x0F, 0x01, 0xF0], m16, sel("i286")).map(|d| d.insn),
            Some(Insn::LmswEw)
        );
        // 186 では 0F が POP CS なので副表へは落ちない。
        assert_eq!(
            decode_map(&[0x0F, 0x01, 0xE0], m16, sel("i186")).map(|d| d.insn),
            Some(Insn::PopCs)
        );
    }

    #[test]
    fn model_defs_and_default_feats() {
        // 既定（先頭）モデルは x86_64 で、SSE4.2 までを含む。
        assert_eq!(MODEL_DEFS[0].0, "x86_64");
        assert_ne!(DEFAULT_FEATS & FEAT_SSE2, 0);
        assert_ne!(DEFAULT_FEATS & FEAT_SSE, 0);
        assert_ne!(DEFAULT_FEATS & FEAT_CPUID, 0);
        assert_ne!(DEFAULT_FEATS & FEAT_SSE4_2, 0);
        // モデル行は (名前, 親, 追加, 削除, ident) の5項。8088 は
        // POP CS と 0x82 別名の世代旗を持つ。
        let i8088 = MODEL_DEFS.iter().find(|r| r.0 == "i8088").unwrap();
        assert!(i8088.2.contains(&"pop_cs") && i8088.2.contains(&"op82"));
        // v2 は v1 を親に popcnt/cx16 を足す（ident は親から継承する）。
        let v4 = MODEL_DEFS.iter().find(|r| r.0 == "x86_64_v4").unwrap();
        assert_eq!(v4.1, "x86_64_v3");
        let v2 = MODEL_DEFS.iter().find(|r| r.0 == "x86_64_v2").unwrap();
        assert!(v2.2.contains(&"popcnt"));
        assert_eq!(
            v4.4.iter().find(|(k, _)| *k == "cpuid.family").unwrap().1,
            "6"
        );
        // ident の feature→CPUID ビット表が機能と対応する。
        assert!(IDENT_BITS.iter().any(|(f, ..)| *f == "sse2"));
        assert!(FEAT_BITS.iter().any(|(f, _)| *f == "sse4_2"));
    }

    #[test]
    fn model_params_resolve() {
        // bsf_zero_input は全モデルで宣言値 unchanged(0)。オーバーライドは
        // 親連鎖で解決され、未知のモデル名は既定値になる。
        assert_eq!(DEFAULT_PARAMS.bsf_zero_input, 0);
        assert_eq!(model_params("x86_64").bsf_zero_input, 0);
        assert_eq!(model_params("i8088").bsf_zero_input, 0);
        assert_eq!(model_params("nope"), DEFAULT_PARAMS);
        // 既定モデルと全モデルで値が解決される（親は空でないことを前提にしない）。
        for row in MODEL_DEFS {
            let _ = model_params(row.0);
        }
    }
}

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
