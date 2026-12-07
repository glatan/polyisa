// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86/x86-64 の JIT 翻訳器（`X86Tx`）とブロック実行ブリッジである。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::run::{Outcome, TrapHandler, TrapOutcome};
use polyisa_guest_x86::{Insn, sem};
use polyisa_mem::VirtAddr;
use polyisa_os_linux::x86::Linux;
use polyisa_sem::{Backend, ExceptionKind};

use super::elf_run::{default_sel, run_image_x86_64_impl};
use super::exec::{acc_fetch, divprobe, eip_of, host_tsc, step_x86, trace_insn};
use super::map_dispatch::dispatch_map;

// ---- JIT（段階 9）----

/// 1 ブロックに記録する命令数の上限。x86 は 1 命令あたりの IR が
/// 重いので a64/arm より小さく取る。
const MAX_BLOCK_INSNS: usize = 16;

/// POLYISA_JIT_DUMP_IR: IR dump の対象指定（"all" または pc）。起動時解決。
fn jit_dump_ir() -> Option<&'static str> {
    use std::sync::OnceLock;
    static V: OnceLock<Option<String>> = OnceLock::new();
    V.get_or_init(|| std::env::var("POLYISA_JIT_DUMP_IR").ok())
        .as_deref()
}

/// 診断用に block 長を環境変数で潰せるようにする（POLYISA_JIT_MAX_INSNS=1 で
/// 全 block が単一命令になり、block 境界＝命令境界のトレースが取れる）。
fn max_block_insns() -> usize {
    use std::sync::OnceLock;
    static V: OnceLock<usize> = OnceLock::new();
    *V.get_or_init(|| {
        std::env::var("POLYISA_JIT_MAX_INSNS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(MAX_BLOCK_INSNS)
    })
}

/// x86/x86-64 の翻訳器。`is64`/`feats`/`params` は実行と同じ
/// 設定で固定する。
pub struct X86Tx {
    pub is64: bool,
    pub feats: u128,
    pub params: polyisa_guest_x86::Params,
    /// 直前の `record` が埋め込んだ fs/gs（secondary cache の
    /// エントリ条件に使う。`record` は `&self` なので内部可変）。
    seg: core::cell::Cell<polyisa_jit::SegUse>,
}

/// ユーザーモード JIT 用の map decode。実モードの世代別名や
/// CS 限界は関係ないので、32/64 ビットモードの通常形だけを読む。
fn decode_map_user(
    mem: &polyisa_mem::AddressSpace,
    pc: u64,
    is64: bool,
    feats: u128,
) -> Option<polyisa_guest_x86::MapDec> {
    // 命令バイトは最大 15B。1 バイトずつ読むと mem.read（ページ表の
    // 検索を伴う）が 15 回走るので、ページ内の分を 1 回で読み、
    // 境界を跨ぐときだけ次ページをもう 1 回読む。次ページが未写像
    // なら手元のバイトだけでデコードする（従来のバイト読みと同じ
    // 縁処理。命令がページ末で終わるときに誤って失敗しないため）。
    let mut buf = [0u8; 15];
    let in_page = (polyisa_mem::PAGE_SIZE - (pc & (polyisa_mem::PAGE_SIZE - 1))) as usize;
    let first = in_page.min(15);
    let mut n = 0usize;
    if mem
        .read(VirtAddr(pc), &mut buf[..first], acc_fetch())
        .is_ok()
    {
        n = first;
        if first < 15
            && mem
                .read(
                    VirtAddr(pc + first as u64),
                    &mut buf[first..15],
                    acc_fetch(),
                )
                .is_ok()
        {
            n = 15;
        }
    }
    let adr = if is64 {
        polyisa_guest_x86::MODE_ADR_A64
    } else {
        polyisa_guest_x86::MODE_ADR_A32
    };
    let mut modes = (polyisa_guest_x86::MODE_OPD_O32 << polyisa_guest_x86::MODE_OPD_SHIFT)
        | (adr << polyisa_guest_x86::MODE_ADR_SHIFT);
    if is64 {
        modes |= polyisa_guest_x86::MODE_M64;
    }
    polyisa_guest_x86::decode_map(&buf[..n], modes, feats)
}

/// 実行時の可変長メモリや host 浮動小数点に依存し、IR ではなく
/// インタプリタの concrete hook で実行する命令。ブロックの手前で
/// 切って、先頭なら 1 命令ぶんインタプリタへ任せる。
fn map_needs_concrete(md: &polyisa_guest_x86::MapDec) -> bool {
    use polyisa_guest_x86::Insn;
    if matches!(
        md.insn,
        Insn::XsavecMem | Insn::Xrstor | Insn::Xstore | Insn::RepXstore
    ) {
        return true;
    }
    if matches!(
        md.insn,
        Insn::Ldtilecfg
            | Insn::Sttilecfg
            | Insn::Tilerelease
            | Insn::Tilezero
            | Insn::Tileloadd
            | Insn::Tileloaddt1
            | Insn::Tileloaddrs
            | Insn::Tileloaddrst1
            | Insn::Tilestored
            | Insn::Tdpbssd
            | Insn::Tdpbsud
            | Insn::Tdpbusd
            | Insn::Tdpbuud
            | Insn::Tdpbf16ps
            | Insn::Tdpfp16ps
            | Insn::Tdpbf8ps
            | Insn::Tdpbhf8ps
            | Insn::Tdphbf8ps
            | Insn::Tdphf8ps
            | Insn::Tcmmimfp16ps
            | Insn::Tcmmrlfp16ps
            | Insn::Vsha512rnds2XvHvWv
            | Insn::Vsha512msg1XvWv
            | Insn::Vsha512msg2XvWv
            | Insn::Vsm3msg1XvHvWv
            | Insn::Vsm3msg2XvHvWv
            | Insn::Vsm4key4XvHvWv
            | Insn::Vsm4rnds4XvHvWv
            | Insn::Vcvtneoph2psXvWv
            | Insn::Vcvtneeph2psXvWv
            | Insn::Vcvtneebf162psXvWv
            | Insn::Vcvtneobf162psXvWv
            | Insn::Vbcstnesh2psXvWv
            | Insn::Vbcstnebf162psXvWv
            | Insn::Vcvtneps2bf16XvWv
            | Insn::Vcvtbiasph2bf8XvHvWv
            | Insn::Vcvtbiasph2bf8sXvHvWv
            | Insn::Vcvtbiasph2hf8XvHvWv
            | Insn::Vcvtbiasph2hf8sXvHvWv
            | Insn::VdpphpsXvHvWv
            | Insn::VpinterleavelbXvHvWv
            | Insn::VpinterleavehbXvHvWv
            | Insn::VpinterleavelwXvHvWv
            | Insn::VpinterleavehwXvHvWv
            | Insn::Vcvtph2bf4sXvWv
            | Insn::Vcvtph2snsXvWv
            | Insn::Vcvtph2unsXvWv
            | Insn::Vcvt2ph2bf4sXvHvWv
            | Insn::Vcvt2ph2snsXvHvWv
            | Insn::Vcvt2ph2unsXvHvWv
            | Insn::Vcvtbiasph2bf4sXvHvWv
            | Insn::Vcvtbf162bf4sXvWv
            | Insn::Vcvtbf162snsXvWv
            | Insn::Vcvtbf162unsXvWv
            | Insn::Vcvt2bf162bf4sXvHvWv
            | Insn::Vcvt2bf162snsXvHvWv
            | Insn::Vcvt2bf162unsXvHvWv
            | Insn::Vcvtbiasbf162bf4sXvHvWv
            | Insn::Vcvtbf162uf8XvWv
            | Insn::Vcvtbf162uf8sXvWv
            | Insn::Vcvt2bf162uf8XvHvWv
            | Insn::Vcvt2bf162uf8sXvHvWv
            | Insn::Vcvtbiasbf162bf8XvHvWv
            | Insn::Vcvtbiasbf162bf8sXvHvWv
            | Insn::Vcvtbiasbf162hf8XvHvWv
            | Insn::Vcvtbiasbf162hf8sXvHvWv
            | Insn::Vcvtbf162bf8XvWv
            | Insn::Vcvtbf162bf8sXvWv
            | Insn::Vcvtbf162hf8XvWv
            | Insn::Vcvtbf162hf8sXvWv
            | Insn::Vcvt2bf162bf8XvHvWv
            | Insn::Vcvt2bf162bf8sXvHvWv
            | Insn::Vcvt2bf162hf8XvHvWv
            | Insn::Vcvt2bf162hf8sXvHvWv
            | Insn::Vcvtbf82bf16XvWv
            | Insn::Vcvthf82bf16XvWv
            | Insn::Vcvthf82phXvWv
            | Insn::VmovwXvWv
            | Insn::VmovwWvXv
            | Insn::Vcomisbf16XvWv
            | Insn::Vcvttph2ibsXvWv
            | Insn::Vcvtph2ibsXvWv
            | Insn::Vcvttph2iubsXvWv
            | Insn::Vcvtph2iubsXvWv
            | Insn::VmpsadbwXvHvWvIb
            | Insn::VpdpbssdXvHvWv
            | Insn::VpdpbssdsXvHvWv
            | Insn::VpdpbsudXvHvWv
            | Insn::VpdpbsudsXvHvWv
            | Insn::VpdpbuudXvHvWv
            | Insn::VpdpbuudsXvHvWv
            | Insn::VpdpwsudXvHvWv
            | Insn::VpdpwsudsXvHvWv
            | Insn::VpdpwusdXvHvWv
            | Insn::VpdpwusdsXvHvWv
            | Insn::VpdpwuudXvHvWv
            | Insn::VpdpwuudsXvHvWv
            | Insn::Vcvttsd2sisGvWv
            | Insn::Vcvttsd2usisGvWv
            | Insn::Vcvttss2sisGvWv
            | Insn::Vcvttss2usisGvWv
            | Insn::Vcvttpd2dqsXvWv
            | Insn::Vcvttpd2qqsXvWv
            | Insn::Vcvttpd2udqsXvWv
            | Insn::Vcvttpd2uqqsXvWv
            | Insn::Vcvttps2dqsXvWv
            | Insn::Vcvttps2qqsXvWv
            | Insn::Vcvttps2udqsXvWv
            | Insn::Vcvttps2uqqsXvWv
            | Insn::Vcvttps2ibsXvWv
            | Insn::Vcvtps2ibsXvWv
            | Insn::Vcvttps2iubsXvWv
            | Insn::Vcvtps2iubsXvWv
            | Insn::Vcvttbf162ibsXvWv
            | Insn::Vcvtbf162ibsXvWv
            | Insn::Vcvttbf162iubsXvWv
            | Insn::Vcvtbf162iubsXvWv
            | Insn::VminmaxsdXvHvWvIb
            | Insn::VminmaxshXvHvWvIb
            | Insn::VminmaxssXvHvWvIb
            | Insn::VminmaxphXvHvWvIb
            | Insn::VminmaxpsXvHvWvIb
            | Insn::VminmaxpdXvHvWvIb
            | Insn::Vminmaxbf16XvHvWvIb
            | Insn::VpmldsabflydqXvHvWvIb
            | Insn::Vcvt2ps2phxXvHvWv
            | Insn::Vgetexpbf16XvWv
            | Insn::Vscalefbf16XvHvWv
            | Insn::Vrndscalebf16XvWvIb
            | Insn::Vgetmantbf16XvWvIb
            | Insn::Vreducebf16XvWvIb
            | Insn::Vfmadd132bf16XvHvWv
            | Insn::Vfmadd213bf16XvHvWv
            | Insn::Vfmadd231bf16XvHvWv
            | Insn::Vfmsub132bf16XvHvWv
            | Insn::Vfmsub213bf16XvHvWv
            | Insn::Vfmsub231bf16XvHvWv
            | Insn::Vfnmadd132bf16XvHvWv
            | Insn::Vfnmadd213bf16XvHvWv
            | Insn::Vfnmadd231bf16XvHvWv
            | Insn::Vfnmsub132bf16XvHvWv
            | Insn::Vfnmsub213bf16XvHvWv
            | Insn::Vfnmsub231bf16XvHvWv
            | Insn::Vcmpbf16KvHvWvIb
            | Insn::Vfpclassbf16KvWvIb
            | Insn::Vaddbf16XvHvWv
            | Insn::Vsubbf16XvHvWv
            | Insn::Vmulbf16XvHvWv
            | Insn::Vdivbf16XvHvWv
            | Insn::Vminbf16XvHvWv
            | Insn::Vmaxbf16XvHvWv
            | Insn::Vsqrtbf16XvWv
            | Insn::Vrcpbf16XvWv
            | Insn::Vrsqrtbf16XvWv
            | Insn::Vdpbf16psXvHvWv
            | Insn::Vcvtph2bf8XvWv
            | Insn::Vcvtph2bf8sXvWv
            | Insn::Vcvtph2hf8XvWv
            | Insn::Vcvtph2hf8sXvWv
            | Insn::Vcvt2ph2bf8XvHvWv
            | Insn::Vcvt2ph2bf8sXvHvWv
            | Insn::Vcvt2ph2hf8XvHvWv
            | Insn::Vcvt2ph2hf8sXvHvWv
    ) {
        return true;
    }
    match md.insn {
        Insn::X87d96 => md.modrm >= 0xC0 && matches!(md.modrm, 0xF0..=0xF3),
        Insn::FnstcwM16 => md.modrm >= 0xC0 && matches!(md.modrm, 0xF9 | 0xFB | 0xFE | 0xFF),
        _ => false,
    }
}

impl X86Tx {
    /// `key`/`ckey` で共有する、翻訳に影響する設定の畳み込み。
    fn mode_key(&self) -> u64 {
        polyisa_guest_x86::params_key(&self.params)
            ^ (self.feats as u64 ^ (self.feats >> 64) as u64).rotate_left(7)
            ^ u64::from(self.is64)
    }
}

/// 状態配列からの fs/gs ベースの読み出し。`get` は &mut を要るので、
/// key/ckey の計算では状態配列を直接読む。
fn seg_bases_of(b: &polyisa_engine::interp::InterpBackend) -> (u64, u64) {
    let at = sem::fs_base_ref().offset();
    let fs = u64::from_le_bytes(b.state[at..at + 8].try_into().unwrap_or([0; 8]));
    let at = sem::gs_base_ref().offset();
    let gs = u64::from_le_bytes(b.state[at..at + 8].try_into().unwrap_or([0; 8]));
    (fs, gs)
}

impl polyisa_jit::Translate for X86Tx {
    fn key(&self, b: &polyisa_engine::interp::InterpBackend, pc: u64) -> u64 {
        // FS/GS ベースは記録時に定数として埋め込まれるため、同じ pc でも
        // ベースが違えば別ブロックにする（syscall でしか変わらない）。
        let (fs, gs) = seg_bases_of(b);
        // 同じ Jit インスタンスを別設定で使い回してもブロックが混ざらない
        // ように、翻訳に影響する設定を全部畳む。
        // メモリ世代を混ぜる。コード領域への書き込みや execve での
        // 空間差し替えで世代が進み、古い内容から記録したブロックは
        // 二度と hit しない。
        pc ^ fs.rotate_left(19)
            ^ gs.rotate_left(41)
            ^ b.mem.generation().rotate_left(29)
            ^ b.mem.space_id().rotate_left(53)
            ^ self.mode_key()
    }

    fn ckey(&self, _b: &polyisa_engine::interp::InterpBackend, pc: u64) -> Option<u64> {
        // pc + 翻訳モード。世代・空間 ID・fs/gs は畳まない: fs/gs は
        // ブロックが使うときだけエントリ条件になる（seg_bases/seg_used）。
        Some(pc ^ self.mode_key())
    }

    fn seg_bases(&self, b: &polyisa_engine::interp::InterpBackend) -> (u64, u64) {
        seg_bases_of(b)
    }

    fn seg_used(&self) -> polyisa_jit::SegUse {
        self.seg.get()
    }

    fn record(
        &self,
        b: &mut polyisa_engine::interp::InterpBackend,
        entry: u64,
    ) -> Option<polyisa_ir::Recorded> {
        // POLYISA_JIT_PROF: デコード/emit/optimize の内訳を jit の
        // PROF_R_* に足す。計測点の rdtsc は prof 有効時だけ発行する。
        let prof = polyisa_jit::prof_enabled();
        let tick = |on: bool| {
            if on { polyisa_jit::host_tsc() } else { 0 }
        };
        let mut t_decode = 0u64;
        let mut t_emit = 0u64;
        let mut irb = polyisa_ir::IrBackend::new();
        // 挙動パラメータは記録時に定数として読まれ、枝が畳まれる。
        polyisa_guest_x86::install_params(&mut irb, &self.params);
        let mut pc = entry;
        let mode = if self.is64 { 64 } else { 32 };
        let mut insns = 0u32;
        let mut su = polyisa_jit::SegUse::default();
        for _ in 0..max_block_insns() {
            let t0 = tick(prof);
            let md = decode_map_user(&b.mem, pc, self.is64, self.feats);
            t_decode += tick(prof).wrapping_sub(t0);
            let Some(md) = md else {
                break;
            };
            b.mem.mark_code(VirtAddr(pc));
            irb.cur_pc = pc;
            irb.cur_next = pc + u64::from(md.len);
            // 無効 LOCK はインタプリタと同じく #UD の記録にする。
            if md.lock && !md.lock_ok {
                if let Err(e) = polyisa_guest_x86::sem_ea::undefined(&mut irb, pc as u32) {
                    irb.abort(e);
                }
                insns += 1;
                break;
            }
            // concrete hook の命令は IR に写さず、ブロックの手前で切る。
            if map_needs_concrete(&md) {
                break;
            }
            // セグメントベースはゲスト状態の定数として埋め込む。変わるのは
            // トラップ経路（arch_prctl/set_thread_area）だけで、それは
            // ブロックの境界なので新しいベースで別ブロックを記録する。
            // 埋め込んだベースは secondary cache のエントリ条件にもなる
            // （使っていなければ鍵から外れてスレッド間で共有できる）。
            let seg = match md.seg {
                0x64 => {
                    let v = b.get(sem::fs_base_ref());
                    su.fs = Some(v);
                    v
                }
                0x65 => {
                    let v = b.get(sem::gs_base_ref());
                    su.gs = Some(v);
                    v
                }
                _ => 0,
            };
            let mark = irb.mark();
            let t0 = tick(prof);
            let r = dispatch_map(
                &mut irb,
                &md,
                pc as u32,
                pc + u64::from(md.len),
                seg,
                false,
                0,
                0,
                mode,
                self.feats,
            );
            t_emit += tick(prof).wrapping_sub(t0);
            match r {
                Ok(true) => {
                    insns += 1;
                }
                Ok(false) | Err(polyisa_ir::IrExit::Unimpl) => {
                    // 未対応形や IR に写せない操作はブロックの手前で切り、
                    // その 1 命令はインタプリタへ任せる。
                    irb.rollback(mark);
                    break;
                }
                Err(e) => {
                    irb.abort(e);
                    insns += 1;
                    break;
                }
            }
            // WRFSBASE/WRGSBASE は fs/gs base を純粋 IR の Set で書くが、
            // ベースはセグメント付きアクセスへ定数として埋め込まれる。
            // 同じブロック内の後続アクセスが古いベースを使わないよう、
            // この命令でブロックを終わらせて次を別ブロックで記録する。
            let fsgs_write = matches!(md.insn, Insn::WrfsbaseRv | Insn::WrgsbaseRv);
            if irb.ir.has_flow() || fsgs_write {
                pc += u64::from(md.len);
                break;
            }
            pc += u64::from(md.len);
        }
        self.seg.set(su);
        if prof {
            use core::sync::atomic::Ordering::Relaxed;
            polyisa_jit::PROF_R_DECODE.fetch_add(t_decode, Relaxed);
            polyisa_jit::PROF_R_EMIT.fetch_add(t_emit, Relaxed);
        }
        if irb.ir.ops.is_empty() {
            return None;
        }
        // 診断: 指定アドレスの block の IR を dump する。
        if let Some(dump) = jit_dump_ir()
            && (dump == "all"
                || u64::from_str_radix(dump.trim_start_matches("0x"), 16).ok() == Some(entry))
        {
            eprintln!("=== IR at {entry:#x} fall={pc:#x} ===");
            for (i, op) in irb.ir.ops.iter().enumerate() {
                eprintln!("  {i}: {op:?}");
            }
            eprintln!("  wids: {:?}", irb.ir.wids);
        }
        Some(polyisa_ir::Recorded {
            entry,
            fall: pc,
            ir: irb.ir,
            insns: insns.max(1),
        })
    }
}

/// `step_x86` の JIT 版。Trap（int 0x80/syscall）はインタプリタと同じく
/// `sys` へ委譲し、記録できない入口は 1 命令ぶんインタプリタで進める。
fn step_x86_jit(
    env: &mut BareEnv,
    sys: &mut dyn TrapHandler,
    jit: &mut polyisa_jit::Jit,
    is64: bool,
    feats: u128,
    params: &polyisa_guest_x86::Params,
    hist: &mut std::collections::VecDeque<(u32, String)>,
) -> Result<(), Outcome> {
    let pc = u64::from(eip_of(env));
    let tx = X86Tx {
        is64,
        feats,
        params: *params,
        seg: core::cell::Cell::default(),
    };
    let flush_each = std::env::var_os("POLYISA_JIT_FLUSH_EACH").is_some();
    let r0 = jit.exec_block(&mut env.backend, &tx, pc);
    if flush_each {
        jit.invalidate();
    }
    let Some((exit, nrun)) = r0 else {
        // 記録できない入口はインタプリタで 1 命令進める。
        // POLYISA_JIT_PROF の interp 成分として区間を計る。
        if polyisa_jit::prof_enabled() {
            let t0 = host_tsc();
            let r = step_x86(env, sys, if is64 { 64 } else { 32 }, feats, hist);
            let t1 = host_tsc();
            polyisa_jit::PROF_INTERP.fetch_add(t1 - t0, core::sync::atomic::Ordering::Relaxed);
            return r;
        }
        return step_x86(env, sys, if is64 { 64 } else { 32 }, feats, hist);
    };
    // block が実際に実行された場合だけここで trace する。fallback は
    // step_x86 側で trace されるので二重にはならない。
    trace_insn(pc);
    divprobe(env, pc);
    let r = match exit {
        polyisa_jit::BlockExit::Next(next) => {
            env.backend.set(sem::eip_ref(), next as u32);
            env.pc = next;
            env.steps += nrun;
            Ok(())
        }
        polyisa_jit::BlockExit::Raise { e, pc, next } => {
            // 例外が起きた命令に eip を合わせる（インタプリタと同じ状態）。
            env.backend.set(sem::eip_ref(), pc as u32);
            env.pc = pc;
            if e.kind == ExceptionKind::Trap {
                // 診断：構造 syscall 選択 flush のために syscall 番号を
                // 事前に取得する（終了後は rax が返り値で上書きされる）。
                let pre_rax = u64::from(env.backend.get(sem::Gpr(0).state()));
                match sys.handle_trap(env, e.code as u32) {
                    TrapOutcome::Handled => {
                        // ハンドラが eip を動かさなければ次の命令へ進む。
                        if u64::from(eip_of(env)) == pc {
                            env.backend.set(sem::eip_ref(), next as u32);
                            env.pc = next;
                        }
                        // 診断: syscall はメモリ構造を変えうるので全 block を
                        // 捨てる。invalidation 欠落の切り分け用。
                        if std::env::var_os("POLYISA_JIT_FLUSH_ALL").is_some() {
                            jit.invalidate();
                        }
                        // 診断：構造 syscall（mmap/mprotect/munmap/brk/mremap/
                        // madvise/shmat/shmdt）のときだけ破棄する。
                        if std::env::var_os("POLYISA_JIT_FLUSH_STRUCT").is_some()
                            && matches!(pre_rax, 9 | 10 | 11 | 12 | 25 | 28 | 30 | 31)
                        {
                            jit.invalidate();
                        }
                        // 診断：POLYISA_JIT_FLUSH_LIST="12" 等で syscall 番号を
                        // 指定して選択 flush（二分探索用）。
                        {
                            use std::sync::OnceLock;
                            static LIST: OnceLock<Vec<u64>> = OnceLock::new();
                            let list = LIST.get_or_init(|| {
                                std::env::var("POLYISA_JIT_FLUSH_LIST")
                                    .ok()
                                    .map(|v| {
                                        v.split(',')
                                            .filter_map(|t| t.trim().parse::<u64>().ok())
                                            .collect()
                                    })
                                    .unwrap_or_default()
                            });
                            if !list.is_empty() && list.contains(&pre_rax) {
                                jit.invalidate();
                            }
                        }
                        Ok(())
                    }
                    TrapOutcome::Exit(code) => {
                        if sys.take_exit(env, code) {
                            Ok(())
                        } else {
                            Err(Outcome::Exit(u64::from(sys.final_exit_code(code))))
                        }
                    }
                    TrapOutcome::Blocked => {
                        if sys.on_block(env) {
                            Ok(())
                        } else {
                            Err(Outcome::Deadlock)
                        }
                    }
                    TrapOutcome::Unimplemented => Err(Outcome::Unimplemented { pc, word: 0 }),
                }
            } else {
                // 非 Trap の CPU 例外はインタプリタと同様 OS パーソナリティへ
                // 渡し、Linux シグナルへ変換する。処理できなければ VM 境界。
                match sys.handle_exception(env, e) {
                    TrapOutcome::Handled => Ok(()),
                    TrapOutcome::Exit(code) => {
                        if sys.take_exit(env, code) {
                            Ok(())
                        } else {
                            Err(Outcome::Exit(u64::from(sys.final_exit_code(code))))
                        }
                    }
                    TrapOutcome::Blocked => {
                        if sys.on_block(env) {
                            Ok(())
                        } else {
                            Err(Outcome::Deadlock)
                        }
                    }
                    TrapOutcome::Unimplemented => Err(Outcome::Unimplemented { pc, word: 0 }),
                }
            }
        }
        polyisa_jit::BlockExit::Unimpl { pc } => {
            env.backend.set(sem::eip_ref(), pc as u32);
            env.pc = pc;
            Err(Outcome::Unimplemented { pc, word: 0 })
        }
    };
    if r.is_ok() {
        // 連鎖で実行した実命令数をスケジューラの量子に還元する。
        if polyisa_jit::prof_enabled() {
            let t0 = host_tsc();
            sys.after_step_n(env, nrun);
            let t1 = host_tsc();
            polyisa_jit::PROF_SCHED.fetch_add(t1 - t0, core::sync::atomic::Ordering::Relaxed);
        } else {
            sys.after_step_n(env, nrun);
        }
        if let Some(code) = sys.take_async_exit()
            && !sys.take_exit(env, code)
        {
            return Err(Outcome::Exit(u64::from(sys.final_exit_code(code))));
        }
    }
    r
}

/// `run_mode_ex` の JIT 版。初期設定はインタプリタと同じ。
#[allow(clippy::too_many_arguments)]
pub fn run_mode_ex_jit(
    env: &mut BareEnv,
    entry: u32,
    sys: &mut impl TrapHandler,
    limit: u64,
    is64: bool,
    feats: u128,
    params: &polyisa_guest_x86::Params,
    jit: &mut polyisa_jit::Jit,
) -> Outcome {
    polyisa_guest_x86::install_params(&mut env.backend, params);
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), entry);
    env.backend.addr_mask = if is64 { u64::MAX } else { 0xffff_ffff };
    env.backend.mode_tag = if is64 { 64 } else { 32 };
    let _ = sys.on_block(env);
    let mut hist = std::collections::VecDeque::<(u32, String)>::with_capacity(33);
    let out = polyisa_engine::run::run(
        env,
        sys,
        limit,
        |env| u64::from(eip_of(env)),
        |env, sys| {
            let m = env.backend.mode_tag;
            let cur64 = if m == 0 { is64 } else { m == 64 };
            step_x86_jit(env, sys, jit, cur64, feats, params, &mut hist)
        },
    );
    // インタプリタ経路と同じく、root 終了後の尻尾実行が予算を
    // 使い切ったときは root のコードで締める。
    match out {
        Outcome::StepLimit { .. } => match sys.root_exit_code() {
            Some(code) => Outcome::Exit(u64::from(code)),
            None => out,
        },
        _ => out,
    }
}

/// `run_image_x86_64_ex` の JIT 版。差分テストが使う。
pub fn run_image_x86_64_ex_jit(
    bytes: &[u8],
    prog: &str,
    argv: &[String],
    sys: &mut Linux,
    feats: u128,
    jit: &mut polyisa_jit::Jit,
) -> Result<u64, String> {
    let sel = default_sel();
    run_image_x86_64_impl(
        bytes,
        prog,
        argv,
        &[],
        sys,
        feats,
        &sel.features,
        &sel.ident,
        Some(jit),
        &polyisa_guest_x86::DEFAULT_PARAMS,
        false,
    )
}

/// `run_elf_x86_64_captured` の JIT 版。
pub fn run_elf_x86_64_captured_jit(
    path: &str,
    argv: &[String],
    jit: &mut polyisa_jit::Jit,
) -> Result<(u64, Vec<u8>), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path} を読み込めない: {e}"))?;
    let mut sys = Linux::x86_64();
    let captured = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    sys.capture_out = Some(std::rc::Rc::clone(&captured));
    let code = run_image_x86_64_ex_jit(
        &bytes,
        path,
        argv,
        &mut sys,
        polyisa_guest_x86::DEFAULT_FEATS,
        jit,
    )?;
    Ok((code, captured.borrow().clone()))
}
