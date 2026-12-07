// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! LoongArch の CPU 状態参照・レジスタ読み書き・共通補助である。

use polyisa_mem::{Access, AccessKind, Align, Endian};
use polyisa_sem::{Backend, ExceptionKind, GuestException, StateArray, StateRef, W32, W64, W128};

use crate::CpuState;

/// Trap コード（`handle_trap` に渡る内部番号）。
/// `syscall` の発行点（code15 は命令語の即値）。OS
/// パーソナリティは syscall 番号を $a7 から読む。
pub const TRAP_SYS: u64 = 0x1000;
/// 特権・未定義の命令（実行ループは Unimplemented 扱い）。
pub const TRAP_ILL: u64 = 4;
/// `break` 発行点。code = `TRAP_BRK_BASE` | code15。
pub const TRAP_BRK_BASE: u64 = 0x2000;
/// `dbcl` 発行点。code = `TRAP_DBG_BASE` | code15。
pub const TRAP_DBG_BASE: u64 = 0x4000;

/// CPU 状態の位置たち。
#[must_use]
pub fn pc_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, pc))
}

/// 汎用レジスタ $r`i`（0–31）。
/// 動的番号のため配列ではなくオフセット計算で引く。
#[must_use]
pub fn r_ref(i: u32) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, r) + (i as usize) * 8)
}

/// FPU レジスタ $f`i` の生ビット格納面。
#[must_use]
pub fn fr_ref(i: u32) -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, f) + (i as usize) * 8)
}

/// FP レジスタ列。
#[must_use]
pub fn fr_array() -> StateArray<W64> {
    StateArray::<W64>::from_layout(core::mem::offset_of!(CpuState, f), 8)
}

/// 汎用レジスタ列。
#[must_use]
pub fn gr_array() -> StateArray<W64> {
    StateArray::<W64>::from_layout(core::mem::offset_of!(CpuState, r), 8)
}

/// FCC フラグ束（FCC0-FCC7、下位 8 ビット）。
#[must_use]
pub fn fcc_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, fcc))
}

/// FCSR 列（FCSR0-FCSR3。添字は fcsr 番号）。
/// Ref: SPEC-LOONGARCH-RM §3.2（FCSR0-FCSR3）.
#[must_use]
pub fn fcsr_array() -> StateArray<W32> {
    StateArray::<W32>::from_layout(core::mem::offset_of!(CpuState, fcsr), 4)
}

/// 安定カウンタ（RDTIME 系が読む決定論的時計）。
#[must_use]
pub fn cnt_ref() -> StateRef<W64> {
    StateRef::<W64>::from_offset(core::mem::offset_of!(CpuState, stable_counter))
}

/// CPUCFG の構成情報列（word 番号を添字に取る）。
#[must_use]
pub fn cpucfg_array() -> StateArray<W32> {
    StateArray::<W32>::from_layout(core::mem::offset_of!(CpuState, cpucfg), 4)
}

/// 特権 CSR 配列（添字は csr 番号）。
#[must_use]
pub fn csr_array() -> StateArray<W64> {
    StateArray::<W64>::from_layout(core::mem::offset_of!(CpuState, csr), 8)
}

/// LSX ベクトルレジスタ列（16 バイト幅。添字は vr 番号）。
/// Ref: SPEC-LOONGARCH-RM Vol.2 §1.
#[must_use]
pub fn vr_array() -> StateArray<W128> {
    StateArray::<W128>::from_layout(core::mem::offset_of!(CpuState, vr), 16)
}

/// 定数。
pub(super) fn k<B: Backend>(b: &mut B, v: u64) -> B::V<W64> {
    b.konst::<W64>(v)
}

/// $r`i` を読む。$r0 は常に 0。
pub(super) fn rget<B: Backend>(b: &mut B, i: u64) -> B::V<W64> {
    if i == 0 {
        return k(b, 0);
    }
    let ix = b.konst::<W32>(i as u32);
    b.get_indexed(gr_array(), ix)
}

/// $r`i` へ書く。$r0 への書き込みは捨てる。
pub(super) fn rset<B: Backend>(b: &mut B, i: u64, v: B::V<W64>) {
    if i == 0 {
        return;
    }
    let ix = b.konst::<W32>(i as u32);
    b.set_indexed(gr_array(), ix, v);
}

/// `.w` 結果の 32 ビット切り詰め＋符号拡張。
/// LA64 では .w 命令の結果は 64 ビットに符号拡張される。
/// Ref: SPEC-LOONGARCH-RM §2.1（.W 結果の符号拡張）.
pub(super) fn sext_w<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let t = b.trunc::<W64, W32>(v);
    b.sext::<W32, W64>(t)
}

/// v の下位 32 ビットをゼロ拡張して 64 ビットにする。
pub(super) fn zext_w<B: Backend>(b: &mut B, v: B::V<W64>) -> B::V<W64> {
    let t = b.trunc::<W64, W32>(v);
    b.zext::<W32, W64>(t)
}

/// ホスト側の符号拡張（即値用）。
pub(super) fn sext_n(v: u64, bits: u32) -> u64 {
    (((v as i64) << (64 - bits)) >> (64 - bits)) as u64
}

/// データアクセス属性（常に LE・非整列許容）。実機では
/// 非整列の ld/st をハードウェアが透過的に処理し、musl の
/// memcpy/memset もそれに依存するため Unaligned を選ぶ。
/// Ref: SPEC-LOONGARCH-RM §2.2.3（非整列アクセス）.
pub(super) const DATA: Access = Access {
    endian: Endian::Le,
    align: Align::Unaligned,
    kind: AccessKind::DataRead,
};

/// ストア用属性（DATA と同じく非整列許容）。
pub(super) const STORE: Access = Access {
    endian: Endian::Le,
    align: Align::Unaligned,
    kind: AccessKind::DataWrite,
};

/// 例外を投げる。
pub(super) fn raise<B: Backend>(b: &mut B, kind: ExceptionKind, code: u64) -> B::Exit {
    b.raise(GuestException {
        kind,
        code,
        addr: None,
        in_delay_slot: false,
    })
}

/// 分岐オフセットの符号拡張（ops 値は生の符号なし域）。
/// `scaled` が真なら ops 値は既に <<2 済み（extract_ops が
/// Parts の <<2 を畳んだ形）で、ビット幅は元の幅＋2。
pub(super) fn offs_n(v: u64, bits: u32, scaled: bool) -> i64 {
    let w = if scaled { bits + 2 } else { bits };
    (sext_n(v, w) as i64) << if scaled { 0 } else { 2 }
}

/// ld.* の共通部。`ea = rj + sext(si12)`。
pub(super) fn ldst_ea<B: Backend>(b: &mut B, ops: &[u64]) -> B::V<W64> {
    let base = rget(b, ops[1]);
    let d = k(b, sext_n(ops[2], 12));
    b.add(base, d)
}

/// bound check 例外の trap コード（`handle_trap` へ渡る内部番号）。
/// Ref: SPEC-LOONGARCH-RM §2.2.3.4（BCE）.
pub const TRAP_BND: u64 = 5;
