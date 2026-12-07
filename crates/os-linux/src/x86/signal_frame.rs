// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux のシグナル ABI 定数とシグナルフレーム構築・復元処理。
//!
//! x86-64/x32/i386 の `rt_sigframe`・`sigaction`・`sigaltstack`・FP/XSAVE 状態を扱う実装である。

use super::*;
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_sem::{Backend, W64};

/// `rt_sigaction` で覚えるハンドラの内容。Linux の
/// kernel_sigaction（x86-64 では handler/flags/restorer/mask の
/// 32 バイト、i386 は 20 バイト）に対応する。
// Ref: SRC-LINUX (7.3) arch/x86/kernel/signal.c.
#[derive(Clone, Copy, Default, Debug)]
pub struct SigAct {
    /// ハンドラのアドレス。0=SIG_DFL、1=SIG_IGN。
    pub handler: u64,
    /// SA_* フラグ（SA_NODEFER/SA_RESETHAND/SA_RESTORER を使う）。
    pub flags: u64,
    /// SA_RESTORER が指す復帰コード。rt_sigreturn を呼ぶ。
    pub restorer: u64,
    /// ハンドラ実行中に足すシグナルマスク。
    pub mask: u64,
}

/// 代替シグナルスタックの設定。Linux task の `sas_ss_*` に対応する。
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct SigAltStack {
    pub sp: u64,
    pub size: u64,
    pub flags: u64,
}

impl SigAltStack {
    /// `__on_sig_stack(sp)`。SS_AUTODISARM の影響を受けない raw 判定。
    pub fn raw_on_stack(self, sp: u64) -> bool {
        self.size != 0 && sp > self.sp && sp.wrapping_sub(self.sp) <= self.size
    }

    /// `on_sig_stack(sp)`。SS_AUTODISARM では常に偽。
    pub fn on_stack(self, sp: u64) -> bool {
        self.flags & SS_AUTODISARM == 0 && self.raw_on_stack(sp)
    }

    /// `sas_ss_flags(sp)` の動的部分。SS_DISABLE / SS_ONSTACK / 0。
    pub fn status_flags(self, sp: u64) -> u64 {
        if self.size == 0 {
            SS_DISABLE
        } else if self.on_stack(sp) {
            SS_ONSTACK
        } else {
            0
        }
    }

    /// SA_ONSTACK 配送で使う最初のスタックポインタ。
    /// `redzone` は切り替え前の現在スタックだけで引く。代替スタックへ
    /// 切り替えるときは新しいスタックトップがそのまま使われる。
    /// 戻り値は (sp, entering_altstack, nested_altstack)。
    pub fn delivery_sp(self, sp: u64, onstack: bool, redzone: u64) -> (u64, bool, bool) {
        let nested = self.on_stack(sp);
        let sp = sp.wrapping_sub(redzone);
        if onstack && self.status_flags(sp) == 0 {
            (self.sp.wrapping_add(self.size), true, nested)
        } else {
            (sp, false, nested)
        }
    }
}

/// `sigaltstack` の uss/uoss 形式を読む。x86-64 は 24 バイト、
/// i386/x32 は compat_stack_t の 12 バイト。
pub fn sigaltstack_read(env: &mut BareEnv, addr: u64, wide: bool) -> Option<SigAltStack> {
    if wide {
        Some(SigAltStack {
            sp: frd64(env, addr)?,
            // ss_flags は int。8–15 バイト目の上位 4 バイトは padding。
            flags: frd32(env, addr + 8)?.into(),
            size: frd64(env, addr + 16)?,
        })
    } else {
        Some(SigAltStack {
            sp: frd32(env, addr)?.into(),
            flags: frd32(env, addr + 4)?.into(),
            size: frd32(env, addr + 8)?.into(),
        })
    }
}

/// `sigaltstack` の uoss 形式を書く。
pub fn sigaltstack_write(env: &mut BareEnv, addr: u64, ss: SigAltStack, wide: bool) -> bool {
    if wide {
        fwr(env, addr, ss.sp, 8)
            && fwr(env, addr + 8, ss.flags, 4)
            && fwr(env, addr + 12, 0, 4)
            && fwr(env, addr + 16, ss.size, 8)
    } else {
        fwr(env, addr, ss.sp, 4)
            && fwr(env, addr + 4, ss.flags, 4)
            && fwr(env, addr + 8, ss.size, 4)
    }
}

/// x86 カーネルが AT_MINSIGSTKSZ に使う worst-case フレーム量の近似。
/// sigframe_ia32(732) + frame padding(15) + xsave padding(63) + fpstate。
pub fn min_sigstksz_for_xfeatures(xfeatures: u64) -> u64 {
    let fpstate = if xfeatures != 0 {
        // XSAVE 形式は 576 バイト以上で、末尾に magic2 がある。
        // x86-64 カーネルの worst case には ia32 の legacy header 112 も入る。
        polyisa_guest_x86::cpuid::xstate_size(xfeatures) + 4 + 112
    } else {
        512
    };
    (732 + 15 + 63 + fpstate).next_multiple_of(16)
}

/// 動的 xfeature 許可後の sigaltstack 検査に使う必要量。
/// auxv の worst-case 値から fpstate 保存形式に伴う magic2 と
/// ia32 legacy header 分を除く。Linux の max_frame_size 差分に対応する。
pub fn required_sigstksz_for_xfeatures(xfeatures: u64) -> u64 {
    min_sigstksz_for_xfeatures(xfeatures)
        .saturating_sub(4 + 112)
        .max(MINSIGSTKSZ)
}

/// SA_ONSTACK で配送する。
pub const SA_NOCLDSTOP: u64 = 1;
pub const SA_NOCLDWAIT: u64 = 2;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_ONSTACK: u64 = 0x0800_0000;
/// 代替スタック上で実行中を表す ss_flags の値。
pub const SS_ONSTACK: u64 = 1;
/// ハンドラ実行中に当該シグナル自身を止めない。
pub const SA_NODEFER: u64 = 0x4000_0000;
/// 配送のたびにハンドラを SIG_DFL に戻す。
pub const SA_RESETHAND: u64 = 0x8000_0000;
/// `restorer` が有効（x86-64 の rt_sigaction では必須）。
pub const SA_RESTORER: u64 = 0x0400_0000;
/// 代替スタックなしを表す ss_flags の値。
pub const SS_DISABLE: u64 = 2;
/// 配送時に代替スタック設定を自動解除する。
pub const SS_AUTODISARM: u64 = 1 << 31;
/// ss_flags に許される制御ビット。
pub const SS_FLAG_BITS: u64 = SS_AUTODISARM;
/// uapi の固定最小シグナルスタック。
pub const MINSIGSTKSZ: u64 = 2048;
/// ucontext.uc_flags。xsave fpstate が sigcontext にある。
pub const UC_FP_XSTATE: u64 = 1;
/// sigcontext.ss が有効。
pub const UC_SIGCONTEXT_SS: u64 = 2;
/// ss の復元を厳密にする 64 ビットモードの印。
pub const UC_STRICT_RESTORE_SS: u64 = 4;
/// rt_sigprocmask の how。現行マスクに加える。
pub const SIG_BLOCK: u64 = 0;
/// rt_sigprocmask の how。現行マスクから外す。
pub const SIG_UNBLOCK: u64 = 1;
/// rt_sigprocmask の how。マスクを置き換える。
pub const SIG_SETMASK: u64 = 2;

/// ゲストメモリから kernel_sigaction を読む。`is64` で配置が変わる。
#[must_use]
pub fn sigact_read(env: &mut BareEnv, addr: u64, is64: bool) -> Option<SigAct> {
    // i386 の構造体は 20 バイト。32 バイト読むとマップ末尾の
    // 構造体で偽の EFAULT になる。
    let mut b = [0u8; 32];
    let n = if is64 { 32 } else { 20 };
    env.backend
        .mem
        .read(polyisa_mem::VirtAddr(addr), &mut b[..n], data_access())
        .ok()?;
    Some(if is64 {
        SigAct {
            handler: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            flags: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            restorer: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            mask: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        }
    } else {
        SigAct {
            handler: u64::from(u32::from_le_bytes(b[0..4].try_into().unwrap())),
            flags: u64::from(u32::from_le_bytes(b[4..8].try_into().unwrap())),
            restorer: u64::from(u32::from_le_bytes(b[8..12].try_into().unwrap())),
            mask: u64::from_le_bytes(b[12..20].try_into().unwrap()),
        }
    })
}

/// ゲストメモリへ kernel_sigaction を書く（oldact の返却用）。
pub fn sigact_write(env: &mut BareEnv, addr: u64, act: &SigAct, is64: bool) -> bool {
    // i386 は 20 バイトだけ書く。32 バイト書くと呼び出し側の
    // バッファの後ろを壊す。
    let mut b = [0u8; 32];
    if is64 {
        b[0..8].copy_from_slice(&act.handler.to_le_bytes());
        b[8..16].copy_from_slice(&act.flags.to_le_bytes());
        b[16..24].copy_from_slice(&act.restorer.to_le_bytes());
        b[24..32].copy_from_slice(&act.mask.to_le_bytes());
    } else {
        b[0..4].copy_from_slice(&(act.handler as u32).to_le_bytes());
        b[4..8].copy_from_slice(&(act.flags as u32).to_le_bytes());
        b[8..12].copy_from_slice(&(act.restorer as u32).to_le_bytes());
        b[12..20].copy_from_slice(&act.mask.to_le_bytes());
    }
    let n = if is64 { 32 } else { 20 };
    env.backend
        .mem
        .write(polyisa_mem::VirtAddr(addr), &b[..n])
        .is_ok()
}

/// ゲストメモリの読み書き。失敗時は None/false。
fn frd64(env: &mut BareEnv, a: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    env.backend
        .mem
        .read(polyisa_mem::VirtAddr(a), &mut b, data_access())
        .ok()?;
    Some(u64::from_le_bytes(b))
}

fn frd32(env: &mut BareEnv, a: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    env.backend
        .mem
        .read(polyisa_mem::VirtAddr(a), &mut b, data_access())
        .ok()?;
    Some(u32::from_le_bytes(b))
}

/// fpstate 領域の各ページを実体化する。lazy ページは CPU 経路の
/// アクセスで PageFault を返すが、mem.write 経由の書き込みはその場で
/// fill される。シグナルフレーム構築のようにカーネル文脈から sem_ea
/// を呼ぶ経路で必要。1 ページにつき 1 バイト書けばページ全体が
/// 実体化される。
fn fpstate_pretouch(env: &mut BareEnv, fp: u64, size: u64) {
    let end = fp.wrapping_add(size);
    let mut page = fp & !0xfffu64;
    loop {
        let _ = env.backend.mem.write(polyisa_mem::VirtAddr(page), &[0u8]);
        if page + 0x1000 > end {
            break;
        }
        page += 0x1000;
    }
}

fn fwr(env: &mut BareEnv, a: u64, v: u64, n: usize) -> bool {
    env.backend
        .mem
        .write(polyisa_mem::VirtAddr(a), &v.to_le_bytes()[..n])
        .is_ok()
}

const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;

/// CPUID.1:ECX[26]（XSAVE）から、Linux が xsave 形式の
/// sigframe を使うかを判定する。cpuid 表の 1 番目は leaf 1、
/// レジスタ index 2 は ECX。
fn signal_use_xsave(env: &mut BareEnv) -> bool {
    env.backend.get(polyisa_guest_x86::sem::cpuid_ref(1, 2)) & (1 << 26) != 0
}

/// sigframe に入れる user xfeatures。Linux の fpstate->user_xfeatures
/// 相当で、FP/SSE は常に含め、残りは OS 対応成分とスレッド許可成分の
/// 交差にする。
pub(crate) fn signal_user_xfeatures(env: &mut BareEnv) -> u64 {
    let supp = env.backend.get(polyisa_guest_x86::sem::xcomp_supp_ref());
    let perm = env.backend.get(polyisa_guest_x86::sem::xcomp_perm_ref());
    0x3 | (supp & perm)
}

/// CPUID.1:EDX[24]（FXSR）。i386 の fpstate は FXSR 対応では
/// legacy `fregs_state` 112 バイトの後ろに FXSAVE/XSAVE 領域を置く。
fn signal_use_fxsr(env: &mut BareEnv) -> bool {
    env.backend.get(polyisa_guest_x86::sem::cpuid_ref(1, 3)) & (1 << 24) != 0
}

/// シグナルハンドラ開始時に user xfeatures を XSAVE init state へ戻す。
/// 中断時の状態は ucontext.fpregs にだけ残る。
pub fn signal_init_user_fpstate(env: &mut BareEnv) -> bool {
    let enabled = signal_user_xfeatures(env);
    let b = &mut env.backend;
    let m = b.konst::<W64>(enabled);
    polyisa_guest_x86::sem_ea::xrstor_init_mask(b, m).is_ok()
}

/// i386 legacy `fregs_state` の先頭 108 バイトと status/magic を書く。
/// ST image は logical ST(0) から並ぶ FSAVE 形式。FXSR 対応では
/// 実データは後続 FXSAVE 領域が正本で、この前置部は互換用の写し。
fn fsave32_header_write(env: &mut BareEnv, fp: u64) -> bool {
    use polyisa_guest_x86::sem;
    let fcw = u64::from(env.backend.get(sem::fcw_ref()));
    let top = u64::from(env.backend.get(sem::top_ref()) & 7);
    let fsw = u64::from(env.backend.get(sem::fsw_ref())) | (top << 11);
    let ftw = u64::from(env.backend.get(sem::ftw_ref()));
    let fip = env.backend.get(sem::fip_ref()) & 0xffff_ffff;
    let fcs = u64::from(env.backend.get(sem::fcs_ref()));
    let fop = u64::from(env.backend.get(sem::fop_ref()) & 0x7ff);
    let fdp = env.backend.get(sem::fdp_ref()) & 0xffff_ffff;
    let fds = u64::from(env.backend.get(sem::fds_ref()));
    for (off, v) in [
        (0u64, fcw),
        (4, fsw),
        (8, ftw),
        (12, fip),
        (16, fcs | (fop << 16)),
        (20, fdp),
        (24, fds),
    ] {
        if !fwr(env, fp + off, v, 4) {
            return false;
        }
    }
    for i in 0..8usize {
        let slot = ((top as usize) + i) & 7;
        let sig = env.backend.get(sem::st_sig_ref(slot));
        let exp = u64::from(env.backend.get(sem::st_exp_ref(slot)));
        let a = fp + 28 + i as u64 * 10;
        if !fwr(env, a, sig, 8) || !fwr(env, a + 8, exp, 2) {
            return false;
        }
    }
    fwr(env, fp + 108, fsw & 0xffff, 4)
}

/// ia32 FXSR frame の legacy FSAVE 前置部を x87 状態へ fold する。
/// Linux は互換性のため FX 領域の x87 部を無視し、この legacy 側を
/// 正本として扱う。SSE/拡張成分はここでは触らない。
fn fsave32_x87_fold(env: &mut BareEnv, fp: u64) -> bool {
    let b = &mut env.backend;
    let a = b.konst::<W64>(fp);
    let ea = polyisa_guest_x86::decode::Rm::Mem { a, wseg: None };
    polyisa_guest_x86::sem_ea::frstor_m(b, &ea, 32, 32).is_ok()
}

/// x86-64/x32 共通の fpstate を書く。返り値は書き込み成功。
/// xsave 対応では標準 XSAVE レイアウトと SW 予約域、非対応では
/// 512 バイトの FXSAVE 配置を使う。
fn fpstate64_write(env: &mut BareEnv, fp: u64) -> bool {
    let use_xsave = signal_use_xsave(env);
    let user_xfeatures = signal_user_xfeatures(env);
    let xstate_size = if use_xsave {
        polyisa_guest_x86::cpuid::xstate_size(user_xfeatures)
    } else {
        512
    };
    // sem_ea の CPU 経路は未実体化の lazy ページで PageFault を返す。
    // シグナルフレームは未踏のスタック深部に書くため、先に mem.write
    // で各ページを実体化する（領域はこれから上書きする新規フレームで
    // 既存データは無く、xsave 形式の padding は零が正しい値）。
    fpstate_pretouch(env, fp, xstate_size + 4);
    if use_xsave {
        for off in (512..576).step_by(8) {
            if !fwr(env, fp + off, 0, 8) {
                return false;
            }
        }
        let b = &mut env.backend;
        let mask = b.konst::<W64>(user_xfeatures);
        if polyisa_guest_x86::sem_ea::xsave_area_mask(b, fp, None, 64, mask).is_err() {
            return false;
        }
        fwr(env, fp.wrapping_add(464), u64::from(FP_XSTATE_MAGIC1), 4)
            && fwr(env, fp.wrapping_add(468), xstate_size + 4, 4)
            && fwr(env, fp.wrapping_add(472), user_xfeatures, 8)
            && fwr(env, fp.wrapping_add(480), xstate_size, 4)
            && fwr(env, fp + xstate_size, u64::from(FP_XSTATE_MAGIC2), 4)
    } else {
        let b = &mut env.backend;
        polyisa_guest_x86::sem_ea::fxsave_area(b, fp, None, 64, true, true).is_ok()
    }
}

/// x86-64/x32 共通の fpstate を復元する。`fp=0` は user xfeatures を
/// init state へ戻す。xstate metadata が不正なら FP/SSE だけを復元する。
fn fpstate64_restore(env: &mut BareEnv, fp: u64) -> Option<()> {
    let use_xsave = signal_use_xsave(env);
    if fp == 0 {
        let enabled = signal_user_xfeatures(env);
        let b = &mut env.backend;
        let mi = b.konst::<W64>(enabled);
        polyisa_guest_x86::sem_ea::xrstor_init_mask(b, mi).ok()?;
        return Some(());
    }
    if use_xsave {
        let magic1 = fp.checked_add(464).and_then(|a| frd32(env, a))?;
        let mut xstate_mask = 0x3;
        let mut as_xstate = false;
        if magic1 == FP_XSTATE_MAGIC1 {
            let extended_size = fp.checked_add(468).and_then(|a| frd32(env, a))?;
            let sw_xfeatures = fp.checked_add(472).and_then(|a| frd64(env, a))?;
            let xstate_size = fp.checked_add(480).and_then(|a| frd32(env, a))?;
            let enabled = signal_user_xfeatures(env);
            let max_size = polyisa_guest_x86::cpuid::xstate_size(enabled) as u32;
            if xstate_size >= 576 && xstate_size <= max_size && xstate_size <= extended_size {
                let magic2 = fp
                    .checked_add(u64::from(xstate_size))
                    .and_then(|a| frd32(env, a))?;
                if magic2 == FP_XSTATE_MAGIC2 {
                    xstate_mask = sw_xfeatures & enabled;
                    as_xstate = true;
                }
            }
        }
        let enabled = signal_user_xfeatures(env);
        let b = &mut env.backend;
        if as_xstate {
            let mask = b.konst::<W64>(xstate_mask);
            polyisa_guest_x86::sem_ea::xrstor_area_mask(b, fp, None, 64, mask).ok()?;
        } else {
            polyisa_guest_x86::sem_ea::fxrstor_area(b, fp, None, 64, 3, 0).ok()?;
        }
        let missing = enabled & !xstate_mask;
        if missing != 0 {
            let mi = b.konst::<W64>(missing);
            polyisa_guest_x86::sem_ea::xrstor_init_mask(b, mi).ok()?;
        }
    } else {
        let b = &mut env.backend;
        polyisa_guest_x86::sem_ea::fxrstor_area(b, fp, None, 64, 3, 0).ok()?;
    }
    Some(())
}

/// x86-64 形式 sigcontext の整数レジスタを復元し、fpstate ポインタを返す。
/// `sc` は sigcontext 先頭のフレーム内アドレス。
fn sigcontext64_read(env: &mut BareEnv, sc: u64) -> Option<u64> {
    let fp = frd64(env, sc + 184)?;
    let mut g = [0u64; 23];
    for (i, v) in g.iter_mut().enumerate() {
        *v = frd64(env, sc + 8 * i as u64)?;
    }
    for (i, v) in g.iter().enumerate().take(8) {
        set64(env, Gpr(8 + i as u8), *v);
    }
    for (i, r) in [7u8, 6, 5, 3, 2, 0, 1].iter().enumerate() {
        set64(env, Gpr(*r), g[8 + i]);
    }
    set64(env, Gpr(4), g[15]);
    env.backend
        .set(polyisa_guest_x86::sem::eflags_ref(), g[17] as u32);
    env.backend
        .set(polyisa_guest_x86::sem::eip_ref(), g[16] as u32);
    Some(fp)
}

/// x86-64 の rt シグナルフレームをスタックに作り、RIP を
/// ハンドラ入口に向ける。失敗（未写像など）なら偽を返す。
/// 配置（`struct rt_sigframe` 相当）:
///   +0    pretcode（SA_RESTORER のアドレス）
///   +8    ucontext: flags,link,stack,mcontext{gregs[23],fpregs*,rsvd}
///         ,sigmask（旧マスク）… +311
///   +312  siginfo（128 バイト、si_signo/si_code=SI_USER/si_pid）
///   fpstate（FXSAVE/XSAVE 配置）はフレームの直上に
///   別置きし、uc_mcontext.fpregs が指す（64 整列が要るため）。
/// フレーム基底は ≡8 (mod 16)。call 直後の関数入口と同じ
/// ABI 整列でハンドラへ入る。RDI=sig, RSI=&info, RDX=&uc。
// Ref: SRC-LINUX (7.3) arch/x86/kernel/signal.c setup_rt_frame.
pub fn rt_sigframe_write(
    env: &mut BareEnv,
    sig: u32,
    act: &SigAct,
    old_mask: u64,
    pid: u64,
) -> bool {
    rt_sigframe_write_ex(env, sig, act, old_mask, 0, pid, SigAltStack::default())
}

/// `rt_sigframe_write` の siginfo 指定版。`si_union` は siginfo の
/// 共用体先頭 8 バイトで、非同期 kill では pid+uid、fault 系では
/// si_addr を置く。x86-64 では fault 系の si_addr も同じ位置にある。
pub fn rt_sigframe_write_ex(
    env: &mut BareEnv,
    sig: u32,
    act: &SigAct,
    old_mask: u64,
    si_code: u64,
    si_union: u64,
    altstack: SigAltStack,
) -> bool {
    const FRAME: u64 = 440;
    const GREGB: u64 = 48; // ucontext.mcontext.gregs のフレーム内オフセット
    let rsp0 = get64(env, Gpr(4));
    let (rsp, entering_altstack, nested_altstack) =
        altstack.delivery_sp(rsp0, act.flags & SA_ONSTACK != 0, 128);
    let use_xsave = signal_use_xsave(env);
    let user_xfeatures = signal_user_xfeatures(env);
    let xstate_size = if use_xsave {
        polyisa_guest_x86::cpuid::xstate_size(user_xfeatures)
    } else {
        512
    };
    let fpstate_size = xstate_size + u64::from(use_xsave) * 4;
    // レッドゾーン(128)を避け、実カーネルと同じく fpstate 全体を
    // 引いてから 64 整列する。フレーム基底は fp の下に ≡8 (mod 16)。
    let fp = rsp.wrapping_sub(fpstate_size) & !63;
    let f = (fp.wrapping_sub(FRAME) & !15).wrapping_sub(8);
    if (entering_altstack || nested_altstack) && !altstack.raw_on_stack(f) {
        return false;
    }
    // ucontext の固定部と siginfo。
    let fields: [(u64, u64); 10] = [
        (f, act.restorer),
        (
            f + 8,
            UC_SIGCONTEXT_SS
                | UC_STRICT_RESTORE_SS
                | if signal_use_xsave(env) {
                    UC_FP_XSTATE
                } else {
                    0
                },
        ), // uc_flags
        (f + 16, 0),               // uc_link
        (f + 24, altstack.sp),     // uc_stack.ss_sp
        (f + 32, altstack.flags),  // uc_stack.ss_flags
        (f + 40, altstack.size),   // uc_stack.ss_size
        (f + GREGB + 184, fp),     // uc_mcontext.fpregs
        (f + 304, old_mask),       // uc_sigmask
        (f + 312, u64::from(sig)), // si_signo+si_errno(=0)
        (f + 312 + 8, si_code),
    ];
    for (a, v) in fields {
        if !fwr(env, a, v, 8) {
            return false;
        }
    }
    if !fwr(env, f + 312 + 16, si_union, 8) {
        // kill では _sifields._kill、fault では si_addr。
        return false;
    }
    // gregs: REG_R8..R15,RDI,RSI,RBP,RBX,RDX,RAX,RCX,RSP,RIP,EFL,
    // CSGSFS,ERR,TRAPNO,OLDMASK,CR2 の順。
    let mut g = [0u64; 23];
    for (i, v) in g.iter_mut().enumerate().take(8) {
        *v = get64(env, Gpr(8 + i as u8));
    }
    for (i, r) in [7u8, 6, 5, 3, 2, 0, 1, 4].iter().enumerate() {
        g[8 + i] = get64(env, Gpr(*r));
    }
    g[16] = u64::from(env.backend.get(polyisa_guest_x86::sem::eip_ref()));
    g[17] = u64::from(env.backend.get(polyisa_guest_x86::sem::eflags_ref()));
    let cs = u64::from(env.backend.get(polyisa_guest_x86::sem::sreg_ref(1)));
    let ss = u64::from(env.backend.get(polyisa_guest_x86::sem::sreg_ref(2)));
    g[18] = cs | (ss << 48);
    g[21] = old_mask;
    for (i, v) in g.iter().enumerate() {
        if !fwr(env, f + GREGB + 8 * i as u64, *v, 8) {
            return false;
        }
    }
    if !fpstate64_write(env, fp) {
        return false;
    }
    // ハンドラへ入る引数とスタック。
    set64(env, Gpr(4), f);
    set64(env, Gpr(7), u64::from(sig));
    set64(env, Gpr(6), f + 312);
    set64(env, Gpr(2), f + 8);
    set64(env, Gpr(0), 0);
    env.backend
        .set(polyisa_guest_x86::sem::eip_ref(), act.handler as u32);
    true
}

/// x32 の rt シグナルフレームをスタックに作る。x32 は ia32 ではなく
/// 64 ビットモードの compat ABI なので、fpstate は x86-64 と同じく
/// FXSAVE/XSAVE 領域を直接置き、sigcontext も 64 ビット形式である。
/// レイアウトは `struct rt_sigframe_x32`（424 バイト）:
///   +0 pretcode(u64), +8 ucontext_x32, +32 sigcontext,
///   +288 compat_sigset_t, +296 compat_siginfo(128 バイト)。
// Ref: SRC-LINUX (7.3) arch/x86/kernel/signal_64.c x32_setup_rt_frame.
pub fn rt_sigframe_x32_write_ex(
    env: &mut BareEnv,
    sig: u32,
    act: &SigAct,
    old_mask: u64,
    si_code: u64,
    si_union: u64,
    altstack: SigAltStack,
) -> bool {
    const FRAME: u64 = 424;
    const SC: u64 = 32;
    let rsp0 = get64(env, Gpr(4));
    let (rsp, entering_altstack, nested_altstack) =
        altstack.delivery_sp(rsp0, act.flags & SA_ONSTACK != 0, 128);
    let use_xsave = signal_use_xsave(env);
    let user_xfeatures = signal_user_xfeatures(env);
    let xstate_size = if use_xsave {
        polyisa_guest_x86::cpuid::xstate_size(user_xfeatures)
    } else {
        512
    };
    let fpstate_size = xstate_size + u64::from(use_xsave) * 4;
    let fp = rsp.wrapping_sub(fpstate_size) & !63;
    // カーネルの round_down(fp - sizeof(frame), 16) - 8。fp は 64 整列。
    let f = (fp.wrapping_sub(FRAME) & !15).wrapping_sub(8);
    if (entering_altstack || nested_altstack) && !altstack.raw_on_stack(f) {
        return false;
    }
    if !fwr(env, f, act.restorer, 8) {
        return false;
    }
    let uc_flags =
        UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS | if use_xsave { UC_FP_XSTATE } else { 0 };
    for (a, v) in [
        (f + 8, uc_flags),        // uc_flags
        (f + 12, 0),              // uc_link
        (f + 16, altstack.sp),    // uc_stack.ss_sp
        (f + 20, altstack.flags), // uc_stack.ss_flags
        (f + 24, altstack.size),  // uc_stack.ss_size
        (f + 28, 0),              // uc__pad0
    ] {
        if !fwr(env, a, v, 4) {
            return false;
        }
    }
    if !fwr(env, f + SC + 184, fp, 8) || !fwr(env, f + 288, old_mask, 8) {
        return false;
    }
    // compat_siginfo は 128 バイト全体を 0 初期化してから書く。
    for off in (0..128).step_by(8) {
        if !fwr(env, f + 296 + off, 0, 8) {
            return false;
        }
    }
    if !fwr(env, f + 296, u64::from(sig), 4)
        || !fwr(env, f + 296 + 8, si_code, 4)
        || !fwr(env, f + 296 + 12, si_union, 4)
    {
        return false;
    }
    // 64 ビット sigcontext の gregs。x32 でもレイアウトは x86-64 と同じ。
    let mut g = [0u64; 23];
    for (i, v) in g.iter_mut().enumerate().take(8) {
        *v = get64(env, Gpr(8 + i as u8));
    }
    for (i, r) in [7u8, 6, 5, 3, 2, 0, 1, 4].iter().enumerate() {
        g[8 + i] = get64(env, Gpr(*r));
    }
    g[16] = u64::from(env.backend.get(polyisa_guest_x86::sem::eip_ref()));
    g[17] = u64::from(env.backend.get(polyisa_guest_x86::sem::eflags_ref()));
    let cs = u64::from(env.backend.get(polyisa_guest_x86::sem::sreg_ref(1)));
    let ss = u64::from(env.backend.get(polyisa_guest_x86::sem::sreg_ref(2)));
    g[18] = cs | (ss << 48);
    // x32 では sigcontext.oldmask に入るのは compat sigset の下位 32 ビット。
    g[21] = old_mask & 0xffff_ffff;
    for (i, v) in g.iter().enumerate() {
        if !fwr(env, f + SC + 8 * i as u64, *v, 8) {
            return false;
        }
    }
    if !fpstate64_write(env, fp) {
        return false;
    }
    set64(env, Gpr(4), f);
    set64(env, Gpr(7), u64::from(sig));
    set64(env, Gpr(6), f + 296);
    set64(env, Gpr(2), f + 8);
    env.backend
        .set(polyisa_guest_x86::sem::eip_ref(), act.handler as u32);
    true
}

/// x32 の rt_sigreturn。`regs->sp - 8` がフレーム基底。sigcontext は
/// x86-64 形式、uc_sigmask は 8 バイトの compat sigset。
pub fn rt_sigframe_x32_read(env: &mut BareEnv) -> Option<u64> {
    const SC: u64 = 32;
    let f = get64(env, Gpr(4)).wrapping_sub(8);
    let mask = frd64(env, f + 288)?;
    let fp = sigcontext64_read(env, f + SC)?;
    fpstate64_restore(env, fp)?;
    Some(mask)
}

/// i386 の rt シグナルフレームをスタックに作り、EIP を
/// ハンドラ入口に向ける。`rt_sigframe_ia32` の配置に合わせる:
///   +0 pretcode, +4 sig, +8 pinfo, +12 puc,
///   +16 siginfo(128), +144 ucontext, +260 retcode。
/// ucontext は flags/link/stack/sigcontext(88)/sigmask(8)。
/// fpstate 拡張はまだ置かず、sigcontext.fpstate=0 とする。
/// i386 では regparm 呼出し規約に合わせて EAX=sig、EDX=&info、
/// ECX=&uc を設定する。失敗（未写像など）なら偽を返す。
pub fn rt_sigframe32_write_ex(
    env: &mut BareEnv,
    sig: u32,
    act: &SigAct,
    old_mask: u64,
    si_code: u64,
    si_union: u64,
    altstack: SigAltStack,
) -> bool {
    const FRAME: u64 = 268;
    const UC: u64 = 144;
    const SC: u64 = UC + 20;
    let esp0 = get64(env, Gpr(4)) & 0xFFFF_FFFF;
    let (esp, entering_altstack, nested_altstack) =
        altstack.delivery_sp(esp0, act.flags & SA_ONSTACK != 0, 0);
    let use_xsave = signal_use_xsave(env);
    let use_fxsr = signal_use_fxsr(env);
    let user_xfeatures = signal_user_xfeatures(env);
    let xstate_size = if use_xsave {
        polyisa_guest_x86::cpuid::xstate_size(user_xfeatures)
    } else {
        512
    };
    let core_size = xstate_size + u64::from(use_xsave) * 4;
    let buf_fx = esp.wrapping_sub(core_size) & !63;
    let fp = if use_fxsr {
        buf_fx.wrapping_sub(112)
    } else {
        buf_fx
    };
    // 64bit 側と同じく、sem_ea の CPU 経路が未実体化ページで
    // PageFault を返さないよう先に実体化する。
    fpstate_pretouch(env, fp, core_size + 112 + 4);
    // fpstate の下に置き、i386 ABI では関数入口で (esp+4) が 16 整列する。
    let f = (fp.wrapping_sub(FRAME) & !15).wrapping_sub(4);
    if (entering_altstack || nested_altstack) && !altstack.raw_on_stack(f) {
        return false;
    }
    let fields: [(u64, u64); 14] = [
        (f, act.restorer),
        (f + 4, u64::from(sig)),
        (f + 8, f + 16),
        (f + 12, f + UC),
        (f + 16, u64::from(sig)), // si_signo
        (f + 20, 0),              // si_errno
        (f + 24, si_code),
        (f + 28, si_union), // compat siginfo の union 先頭
        (f + UC, 0),        // uc_flags
        (f + UC + 4, 0),    // uc_link
        (f + UC + 8, altstack.sp),
        (f + UC + 12, altstack.flags),
        (f + UC + 16, altstack.size),
        (f + UC + 108, old_mask), // uc_sigmask（8 バイト書く）
    ];
    for (a, v) in fields {
        let n = if a == f + UC + 108 { 8 } else { 4 };
        if !fwr(env, a, v, n) {
            return false;
        }
    }
    // sigcontext_32。セレクタ 4 組（gs/fs/es/ds）、整数レジスタ、
    // trapno/err/ip/cs/flags/sp/ss/fpstate/oldmask/cr2 の順。
    let sc = f + SC;
    for i in 0..4u8 {
        // frame 内は gs,fs,es,ds。CpuState の sregs は es,cs,ss,ds,fs,gs。
        let sr = [5u8, 4, 0, 3][usize::from(i)];
        let v = u64::from(env.backend.get(polyisa_guest_x86::sem::sreg_ref(sr)));
        if !fwr(env, sc + u64::from(i) * 4, v, 4) {
            return false;
        }
    }
    for (off, r) in [
        (16u64, 7u8), // edi
        (20, 6),      // esi
        (24, 5),      // ebp
        (28, 4),      // esp
        (32, 3),      // ebx
        (36, 2),      // edx
        (40, 1),      // ecx
        (44, 0),      // eax
    ] {
        let v = get64(env, Gpr(r)) & 0xFFFF_FFFF;
        if !fwr(env, sc + off, v, 4) {
            return false;
        }
    }
    let tail: [(u64, u64); 10] = [
        (sc + 48, 0), // trapno
        (sc + 52, 0), // err
        (
            sc + 56,
            u64::from(env.backend.get(polyisa_guest_x86::sem::eip_ref())),
        ),
        (
            sc + 60,
            u64::from(env.backend.get(polyisa_guest_x86::sem::sreg_ref(1))),
        ),
        (
            sc + 64,
            u64::from(env.backend.get(polyisa_guest_x86::sem::eflags_ref())),
        ),
        (sc + 68, esp),
        (
            sc + 72,
            u64::from(env.backend.get(polyisa_guest_x86::sem::sreg_ref(2))),
        ),
        (sc + 76, fp),
        (sc + 80, old_mask),
        (sc + 84, si_union), // cr2（fault 系では si_addr と同じ）
    ];
    for (a, v) in tail {
        if !fwr(env, a, v, 4) {
            return false;
        }
    }
    if use_fxsr && !fsave32_header_write(env, fp) {
        return false;
    }
    if use_xsave {
        for off in (512..576).step_by(8) {
            if !fwr(env, buf_fx + off, 0, 8) {
                return false;
            }
        }
        let b = &mut env.backend;
        let mask = b.konst::<W64>(user_xfeatures);
        if polyisa_guest_x86::sem_ea::xsave_area_mask(b, buf_fx, None, 32, mask).is_err() {
            return false;
        }
        if !fwr(env, buf_fx + 464, u64::from(FP_XSTATE_MAGIC1), 4)
            || !fwr(env, buf_fx + 468, xstate_size + 4 + 112, 4)
            || !fwr(env, buf_fx + 472, user_xfeatures, 8)
            || !fwr(env, buf_fx + 480, xstate_size, 4)
            || !fwr(env, buf_fx + xstate_size, u64::from(FP_XSTATE_MAGIC2), 4)
        {
            return false;
        }
    } else if use_fxsr {
        let b = &mut env.backend;
        if polyisa_guest_x86::sem_ea::fxsave_area(b, buf_fx, None, 32, true, true).is_err() {
            return false;
        }
        for off in (464..512).step_by(4) {
            if !fwr(env, buf_fx + off, 0, 4) {
                return false;
            }
        }
    } else if !fsave32_header_write(env, fp) || !fwr(env, fp + 110, 0xffff, 2) {
        return false;
    }
    // movl $__NR_rt_sigreturn,%eax; int $0x80。実際の復帰は
    // SA_RESTORER の pretcode を使うが、gdb 互換の領域として残す。
    let retcode = u64::from_le_bytes([0xB8, 0xAD, 0, 0, 0, 0xCD, 0x80, 0]);
    if !fwr(env, f + 260, retcode, 8) {
        return false;
    }
    set64(env, Gpr(4), f);
    set64(env, Gpr(0), u64::from(sig));
    set64(env, Gpr(2), f + 16);
    set64(env, Gpr(1), f + UC);
    env.backend
        .set(polyisa_guest_x86::sem::eip_ref(), act.handler as u32);
    true
}

/// i386 の rt_sigreturn。ESP-4 がフレーム基底。整数レジスタと
/// マスクと fpstate を復元する。
pub fn rt_sigframe32_read(env: &mut BareEnv) -> Option<u64> {
    const UC: u64 = 144;
    const SC: u64 = UC + 20;
    let f = (get64(env, Gpr(4)) & 0xFFFF_FFFF).wrapping_sub(4);
    let mask = frd64(env, f + UC + 108)?;
    let sc = f + SC;
    for (off, r) in [
        (16u64, 7u8),
        (20, 6),
        (24, 5),
        (28, 4),
        (32, 3),
        (36, 2),
        (40, 1),
        (44, 0),
    ] {
        let v = frd32(env, sc + off)?;
        set64(env, Gpr(r), u64::from(v));
    }
    for i in 0..4u8 {
        let sr = [5u8, 4, 0, 3][usize::from(i)];
        let v = frd32(env, sc + u64::from(i) * 4)?;
        env.backend
            .set(polyisa_guest_x86::sem::sreg_ref(sr), v as u16);
    }
    let fp32 = frd32(env, sc + 76)?;
    if fp32 != 0 {
        let fp = u64::from(fp32);
        let use_fxsr = signal_use_fxsr(env);
        let use_xsave = signal_use_xsave(env);
        let buf_fx = if use_fxsr { fp + 112 } else { fp };
        if use_fxsr {
            if use_xsave {
                let mut xstate_mask = 0x3;
                let mut as_xstate = false;
                let magic1 = buf_fx.checked_add(464).and_then(|a| frd32(env, a))?;
                if magic1 == FP_XSTATE_MAGIC1 {
                    let extended_size = frd32(env, buf_fx + 468)?;
                    let sw_xfeatures = frd64(env, buf_fx + 472)?;
                    let xstate_size = frd32(env, buf_fx + 480)?;
                    let enabled = signal_user_xfeatures(env);
                    let max_size = polyisa_guest_x86::cpuid::xstate_size(enabled) as u32;
                    if xstate_size >= 576
                        && xstate_size <= max_size
                        && xstate_size <= extended_size
                        && buf_fx
                            .checked_add(u64::from(xstate_size))
                            .and_then(|a| frd32(env, a))
                            == Some(FP_XSTATE_MAGIC2)
                    {
                        xstate_mask = sw_xfeatures & enabled;
                        as_xstate = true;
                    }
                }
                let enabled = signal_user_xfeatures(env);
                let b = &mut env.backend;
                if as_xstate {
                    let mask = b.konst::<W64>(xstate_mask);
                    polyisa_guest_x86::sem_ea::xrstor_area_mask(b, buf_fx, None, 32, mask).ok()?;
                } else {
                    polyisa_guest_x86::sem_ea::fxrstor_area(b, buf_fx, None, 32, 3, 0).ok()?;
                }
                let missing = enabled & !xstate_mask;
                if missing != 0 {
                    let mi = b.konst::<W64>(missing);
                    polyisa_guest_x86::sem_ea::xrstor_init_mask(b, mi).ok()?;
                }
                // legacy 前置部が x87 の正本。xstate では XSTATE_BV[0] が
                // 立つ場合だけ fold し、clear なら x87 は初期値のままにする。
                let xbv = frd64(env, buf_fx + 512)?;
                let fold_x87 = xstate_mask & 1 != 0 && (!as_xstate || xbv & 1 != 0);
                if fold_x87 && !fsave32_x87_fold(env, fp) {
                    return None;
                }
            } else {
                let b = &mut env.backend;
                polyisa_guest_x86::sem_ea::fxrstor_area(b, buf_fx, None, 32, 3, 0).ok()?;
                if !fsave32_x87_fold(env, fp) {
                    return None;
                }
            }
        } else if !fsave32_x87_fold(env, fp) {
            return None;
        }
    } else {
        // fpstate=0 は FP/SSE/拡張状態を初期状態へ戻す。
        let enabled = signal_user_xfeatures(env);
        let b = &mut env.backend;
        let mi = b.konst::<W64>(enabled);
        polyisa_guest_x86::sem_ea::xrstor_init_mask(b, mi).ok()?;
    }
    let flags = frd32(env, sc + 64)?;
    let ip = frd32(env, sc + 56)?;
    env.backend.set(polyisa_guest_x86::sem::eflags_ref(), flags);
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), ip);
    Some(mask)
}

/// rt_sigreturn。RSP が指すフレームからコンテキスト（レジスタ・
/// FP 状態・マスク）を復元し、復元したシグナルマスクを返す。
/// フレームが読めなければ None。
/// ハンドラの ret が pretcode をポップしてから restorer が走る
/// ので、システムコール時点の RSP はフレーム基底+8 になって
/// いる（カーネルも `sp - sizeof(long)` で基底を求める）。
pub fn rt_sigframe_read(env: &mut BareEnv) -> Option<u64> {
    const GREGB: u64 = 48;
    let f = get64(env, Gpr(4)).wrapping_sub(8);
    let mask = frd64(env, f + 304)?;
    let fp = sigcontext64_read(env, f + GREGB)?;
    fpstate64_restore(env, fp)?;
    Some(mask)
}
