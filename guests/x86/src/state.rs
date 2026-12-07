// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 の CPU 状態構造体（`CpuState`）と既定値初期化である。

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
