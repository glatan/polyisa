// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 状態参照・汎用レジスタ・実効アドレス計算の基本操作である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, StateRef, W8, W16, W32, W64, W128, Width};

use crate::CpuState;

/// 汎用レジスタ番号。0-7=EAX..EDI、8-15=R8D..R15D である。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Gpr(pub u8);

impl Gpr {
    /// EAX を指す。
    pub fn eax() -> Self {
        Self(0)
    }

    /// CPU 状態の対応する要素の下位32ビットを指す。64ビット格納の
    /// 先頭4バイトを指すので、書き込みは上位32ビットを変えない
    /// （x86-64 のゼロ拡張は `clear_hi` が担う）。
    pub fn state(self) -> StateRef<W32> {
        StateRef::<W32>::from_offset(q_ref(self).offset())
    }
}

/// eip を指す。
pub fn eip_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, eip))
}

/// eflags を指す。
pub fn eflags_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, eflags))
}

/// x87 制御ワードを指す。
pub fn fcw_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, fcw))
}

/// x87 の TOP を指す。
pub fn top_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, top))
}

/// x87 レジスタ `i` の指数部を指す。
pub fn st_exp_ref(i: usize) -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, st_exp) + i * 2)
}

/// x87 の full tag word を指す。物理レジスタごとの 2 ビット。
pub fn ftw_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, ftw))
}

/// x87 レジスタ `i` の仮数を指す。
pub fn st_sig_ref(i: usize) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, st_sig) + i * 8)
}

/// x87 last instruction pointer offset。
pub fn fip_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, fip))
}
/// x87 last instruction CS selector。
pub fn fcs_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, fcs))
}
/// x87 last data pointer offset。
pub fn fdp_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, fdp))
}
/// x87 last data selector。
pub fn fds_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, fds))
}
/// x87 last opcode。
pub fn fop_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, fop))
}

/// IA32_MISC_ENABLE (MSR 0x1a0) のモデル化された値を指す。
pub fn misc_enable_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, misc_enable))
}

/// 64ビット汎用レジスタを指す。0-7 は q、8-15 は x、16-31 は x2。
pub fn q_ref(r: Gpr) -> StateRef<W64> {
    if r.0 < 8 {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, q) + (r.0 as usize) * 8)
    } else if r.0 < 16 {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, x) + ((r.0 - 8) as usize) * 8)
    } else {
        StateRef::<W64>::from_offset(
            core::mem::offset_of!(CpuState, x2) + ((r.0 - 16) as usize) * 8,
        )
    }
}

/// 汎用レジスタの上位32ビットを指す（64ビット格納の後半4バイト）。
/// 32ビット書き込みのゼロ拡張（`clear_hi`）がここへ 0 を書く。
pub fn hi_ref(r: Gpr) -> StateRef<W32> {
    StateRef::<W32>::from_offset(q_ref(r).offset() + 4)
}

/// 拡張レジスタ R8-R31 を指す。
pub fn x_ref(r: Gpr) -> StateRef<W64> {
    if r.0 < 16 {
        StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, x) + ((r.0 - 8) as usize) * 8)
    } else {
        StateRef::<W64>::from_offset(
            core::mem::offset_of!(CpuState, x2) + ((r.0 - 16) as usize) * 8,
        )
    }
}

/// FS セグメントベースを指す（x86-64 TLS）。
pub fn fs_base_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, fs_base))
}

/// GS セグメントベースを指す（i386 TLS）。
pub fn gs_base_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, gs_base))
}

/// セグメントセレクタを指す。`i` は 0=ES,1=CS,2=SS,3=DS,4=FS,5=GS。
pub fn sreg_ref(i: u8) -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, sregs) + usize::from(i & 7) * 2)
}

/// x87 ステータスワードを指す（C0-C3 と例外旗。TOP は `top` が正）。
pub fn fsw_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, fsw))
}

/// CPUID リーフ表の `i` 番目のリーフの `r` 番目の出力レジスタを指す。
/// `r` は 0=EAX,1=EBX,2=ECX,3=EDX（`cpuid::LEAF_IDS` と同じ添え字）。
pub fn cpuid_ref(i: usize, r: usize) -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, cpuid) + (i * 4 + r) * 4)
}

/// SSE 制御・状態レジスタを指す（LDMXCSR/STMXCSR が読み書きする）。
pub fn mxcsr_ref() -> StateRef<W32> {
    StateRef::<W32>::from_offset(core::mem::offset_of!(CpuState, mxcsr))
}

/// GDTR/IDTR のベースとリミットを指す。
pub fn gdtr_base_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, gdtr_base))
}
pub fn gdtr_limit_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, gdtr_limit))
}
pub fn idtr_base_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, idtr_base))
}
pub fn idtr_limit_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, idtr_limit))
}

/// LDTR/TR のセレクタを指す。
pub fn ldtr_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, ldtr))
}
pub fn tr_ref() -> StateRef<W16> {
    StateRef::<W16>::from_offset(core::mem::offset_of!(CpuState, tr))
}

/// RDRAND/RDSEED の乱数列状態を指す。
pub fn rand_state_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, rand_state))
}

/// PKRU の `StateRef`。
pub fn pkru_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, pkru))
}

/// XCR0（拡張機能許可ビットマスク）。
pub fn xcr0_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, xcr0))
}

/// 拡張状態の OS 対応マスク（`arch_prctl` XCOMP 系のもと）。
pub fn xcomp_supp_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, xcomp_supp))
}

/// 拡張状態のスレッド許可マスク（`arch_prctl` XCOMP 系）。
pub fn xcomp_perm_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, xcomp_perm))
}

/// 64ビットレジスタを読む。格納は 64 ビット連続なので直接読める。
pub fn read64<B: Backend>(b: &mut B, r: Gpr) -> B::V<W64> {
    b.get(q_ref(r))
}

/// 64ビットレジスタに書く。
pub fn write64<B: Backend>(b: &mut B, rd: Gpr, v: B::V<W64>) {
    b.set(q_ref(rd), v);
}

/// 32ビット書き込みのゼロ拡張（x86-64 で下位32ビット書き込みは上位を消す）。
pub fn clear_hi<B: Backend>(b: &mut B, rd: Gpr) {
    let zero = b.konst::<W32>(0);
    b.set(hi_ref(rd), zero);
}

/// 8ビット GPR の番地を指す。`high` は上位8ビット (AH/CH/DH/BH) で、
/// 64ビット格納の 2 バイト目を指す（REX 命令では high は立たない）。
pub(crate) fn byte_ref(r: Gpr, high: bool) -> StateRef<W8> {
    StateRef::<W8>::from_offset(q_ref(r).offset() + usize::from(high))
}

/// 16ビット GPR の下位半分を指す。
fn w16_ref(r: Gpr) -> StateRef<W16> {
    StateRef::<W16>::from_offset(q_ref(r).offset())
}

/// 16ビット GPR を読む。
pub(crate) fn read16<B: Backend>(b: &mut B, r: Gpr) -> B::V<W16> {
    b.get(w16_ref(r))
}

/// 16ビット GPR に書く（上位は保持）。
pub(crate) fn write16<B: Backend>(b: &mut B, r: Gpr, v: B::V<W16>) {
    b.set(w16_ref(r), v);
}

/// 8ビット GPR を読む。REX ありは低8ビット、REX なしの 4-7 は上位8ビット (AH/CH/DH/BH).
pub(crate) fn read8<B: Backend>(b: &mut B, r: Gpr, high: bool) -> B::V<W8> {
    b.get(byte_ref(r, high))
}

/// 8ビット GPR に書く。REX ありは低8ビット、REX なしの 4-7 は上位8ビット。
pub(crate) fn write8<B: Backend>(b: &mut B, r: Gpr, high: bool, v: B::V<W8>) {
    b.set(byte_ref(r, high), v);
}

pub(crate) fn read<B: Backend>(b: &mut B, r: Gpr) -> B::V<W32> {
    b.get(r.state())
}

pub(crate) fn write<B: Backend>(b: &mut B, rd: Gpr, v: B::V<W32>) {
    b.set(rd.state(), v);
}

pub(crate) const DATA_READ: Access = Access {
    endian: Endian::Le,
    // x86 は非整列アクセスを許す。
    align: Align::Unaligned,
    kind: AccessKind::DataRead,
};

pub(crate) const DATA_WRITE: Access = Access {
    endian: Endian::Le,
    align: Align::Unaligned,
    kind: AccessKind::DataWrite,
};

/// ベース + disp8 の実効アドレスを 64ビットで求める（disp8 は符号付き）。
/// 32ビット時は上位がゼロのため従来と等価である。
pub(crate) fn eff_addr<B: Backend>(b: &mut B, base: Gpr, disp: i8) -> B::V<W64> {
    let r = read64(b, base);
    let d = b.konst::<W64>(disp as i64 as u64);
    b.add::<W64>(r, d)
}

/// SIB base+index にスケールと disp を足した実効アドレス（64ビット）。
pub(super) fn sib_addr_scaled<B: Backend>(
    b: &mut B,
    shift: u32,
    disp: i32,
    base: Gpr,
    idx: Gpr,
) -> B::V<W64> {
    let base = read64(b, base);
    let idx = read64(b, idx);
    let n = b.konst::<W64>(shift as u64);
    let scaled = b.shl::<W64>(idx, n);
    let sum = b.add::<W64>(base, scaled);
    let d = b.konst::<W64>(disp as i64 as u64);
    b.add::<W64>(sum, d)
}

/// SIB 直接番地 base にスケール付き index と disp32 を足した実効アドレス。
/// mod=00 base=101（base なし）の形。
pub(super) fn sib_addr_scaled_abs<B: Backend>(
    b: &mut B,
    shift: u32,
    disp: i32,
    idx: Gpr,
) -> B::V<W64> {
    let idx = read64(b, idx);
    let n = b.konst::<W64>(shift as u64);
    let scaled = b.shl::<W64>(idx, n);
    let d = b.konst::<W64>(disp as i64 as u64);
    b.add::<W64>(scaled, d)
}

/// ベース + disp32 の実効アドレスを求める（disp32 は符号付き）。
pub(crate) fn eff_addr32<B: Backend>(b: &mut B, base: Gpr, disp: i32) -> B::V<W64> {
    let r = read64(b, base);
    let d = b.konst::<W64>(disp as i64 as u64);
    b.add::<W64>(r, d)
}

pub fn esp_ref() -> StateRef<W32> {
    Gpr(4).state()
}

/* ===== XMM 最小セット（SSE2）。DFやMXCSRは扱わず、整数データ移動のみ。 ===== */

/// XMM レジスタ番号。0-15 である（8-15 は REX.R/B で拡張する）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Xmm(pub u8);

/// XMM レジスタを指す。
pub fn xmm_ref(r: Xmm) -> StateRef<W128> {
    StateRef::<W128>::from_offset(core::mem::offset_of!(CpuState, xmm) + (r.0 as usize) * 16)
}

/// YMM 上位 128 ビットの状態参照（XSAVE の YMMH 成分）。
pub fn ymm_hi_ref(r: Xmm) -> StateRef<W128> {
    StateRef::<W128>::from_offset(core::mem::offset_of!(CpuState, ymm_hi) + (r.0 as usize) * 16)
}

/// ベクタレジスタ 0-31 の 128 ビット部分 `part`（0-3）を指す。
/// 0-15 は xmm/ymm_hi/zmm_hi に分散した実配置を解決し、16-31 は
/// `zmm16` を見る。EVEX の L'L に応じて呼び出し側が part 数を選ぶ。
pub fn zreg_ref(r: u8, part: usize) -> StateRef<W128> {
    let off = if r < 16 {
        match part {
            0 => core::mem::offset_of!(CpuState, xmm) + (r as usize) * 16,
            1 => core::mem::offset_of!(CpuState, ymm_hi) + (r as usize) * 16,
            _ => core::mem::offset_of!(CpuState, zmm_hi) + (r as usize) * 32 + (part - 2) * 16,
        }
    } else {
        core::mem::offset_of!(CpuState, zmm16) + (r as usize - 16) * 64 + part * 16
    };
    StateRef::<W128>::from_offset(off)
}

/// VEX/EVEX の xmm/ymm への書き込み時にアーキテクチャ上必要な上位ゼロクリア。
/// AVX-512 環境では MAXVL=512 なので xmm/ymm への書き込みでは bits 256-511
/// （zmm_hi、part 2-3）もゼロにする。AVX-512 無効環境では part 2-3 を読む
/// 命令が存在しないため無害。xmm/ymm を書く全パスで ymm_hi の書き込みと
/// セットで呼ぶ。
pub fn clear_zmm_hi<B: Backend>(b: &mut B, r: u8) {
    let z = b.konst::<W128>(W128::from_u128(0));
    b.set(zreg_ref(r, 2), z);
    b.set(zreg_ref(r, 3), z);
}

/// マスクレジスタ k0-k7 を指す（XSAVE の Opmask 成分）。
pub fn kref(i: u8) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, kmask) + (i as usize) * 8)
}

/// TILECFG の qword（8 本）を指す。XSAVE の XTILECFG 成分用。
pub fn tilecfg_qref(i: usize) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, tilecfg) + i * 8)
}

/// ACE SCALEDATA の qword 要素（128 バイト全体で 16 個）。
pub fn scaledata_qref(i: usize) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, scaledata) + i * 8)
}

/// TMM 領域全体を qword 列として指す。XSAVE の XTILEDATA 成分用
/// （8 タイル×1024 バイト=1024 qword）。XSAVE は設定済み領域
/// だけでなく成分全体を標準形式へ書く。
pub fn tmm_qref(i: usize) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, tmm) + i * 8)
}
