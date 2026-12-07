// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux のプロセス・スレッド・スケジューラ系システムコール（無状態ハンドラ）。
//!
//! 資格情報・プロセス ID・優先度・TLS（`arch_prctl`）・スケジューリングを扱う実装である。

use super::*;
use crate::TrapOutcome;
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_kernel::{ProcessId, ProcessTable};

fn sched_priority_bounds(policy: u64) -> Option<(i32, i32)> {
    match policy {
        0 | 3 | 5 => Some((0, 0)),
        1 | 2 => Some((1, 99)),
        _ => None,
    }
}

pub fn sys_getgid(env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_getpriority(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // getpriority(which, who)。カーネルは nice に 20 を足した値を返す。
    // ここでの nice は 0 なので 20。Ref: SRC-LINUX (7.3).
    let which = get64(env, cx.r_a);
    if which > 2 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 20);
    Some(TrapOutcome::Handled)
}

pub fn sys_getuid(env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // root として uid 0 を返す。
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_rt_sigtimedwait(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 待ち受けはせず、期限切れとして EAGAIN を返す。init が呼ぶ。本格は GAP-0026。
    set64(env, Gpr(0), cx.neg(EAGAIN));
    Some(TrapOutcome::Handled)
}

pub fn sys_sched_get_priority_max(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sched_get_priority_max(policy)。chrt が方針の上限を読む。Ref: SRC-LINUX (7.3).
    let Some((_, max)) = sched_priority_bounds(get64(env, cx.r_a)) else {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    };
    set64(env, Gpr(0), max as u64);
    Some(TrapOutcome::Handled)
}

pub fn sys_sched_get_priority_min(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let Some((min, _)) = sched_priority_bounds(get64(env, cx.r_a)) else {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    };
    set64(env, Gpr(0), min as u64);
    Some(TrapOutcome::Handled)
}

pub fn sys_setgroups(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // setgroups(size, list)。権限がないので常に EPERM。setuidgid がここで止まる。
    // Ref: SRC-LINUX (7.3).
    let _ = get64(env, cx.r_a);
    let _ = get64(env, cx.r_b);
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_setpriority(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // setpriority(which, who, prio)。自プロセス (who=0) は受け、他は EPERM。
    // nice は self、renice <pid> は他プロセス向け。
    let which = get64(env, cx.r_a);
    let who = get64(env, cx.r_b) as i64;
    if which > 2 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if who != 0 {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_setuid(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // setuid 系。資格は変えず常に EPERM。passwd / chpasswd の失敗形合わせ。
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_tgkill(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // tgkill(tgid, tid, sig)。単一スレッド試作として sig==0 は 0 を返す。
    // シグナル番号が範囲外なら EINVAL.
    let sig = if cx.is64 {
        get64(env, Gpr(2))
    } else {
        u64::from(env.backend.get(Gpr(2).state()))
    };
    if sig > 64 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // sig==0 は存在確認であり 0 を返す。他のシグナルは無視して 0 とする。
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_tkill(env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // tkill。単一ゲストでは対象が自分以外に無く、成功として無視する。
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_unshare(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // unshare(flags)。flags=0 だけ受理し、名前空間は作らない。
    // 特権が要るフラグは EPERM。Ref: SRC-LINUX (7.3).
    let flags = get64(env, cx.r_a);
    if flags != 0 {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_getgroups(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // getgroups(size, list)。所属グループは root (0) のみとみなす。
    // size==0 では必要数を返し、そうでなければ GID 0 を書く。
    // Ref: SRC-LINUX (7.3).
    let size = get64(env, cx.r_a);
    let list = get64(env, cx.r_b);
    if size == 0 {
        set64(env, Gpr(0), 1);
        return Some(TrapOutcome::Handled);
    }
    if list == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if env
        .backend
        .mem
        .write(VirtAddr(list), &0u32.to_le_bytes())
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), 1.min(size));
    Some(TrapOutcome::Handled)
}
pub fn sys_personality(state: &mut u64, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // personality(persona)。0xffffffff は現在値を返すだけ。実行形式は変えない。
    // Ref: SRC-LINUX (7.3).
    let persona = get64(env, cx.r_a);
    let old = *state;
    if persona != 0xffff_ffff && persona != u64::MAX {
        *state = persona;
    }
    set64(env, Gpr(0), old);
    Some(TrapOutcome::Handled)
}

/// 入出力優先度の保持値。未設定時は best-effort 4 を返す。
#[derive(Clone, Copy, Debug, Default)]
pub struct IoPriority {
    pub prio: u32,
    pub known: bool,
}

pub fn ioprio_ok(prio: u64) -> bool {
    if prio > 0xffff {
        return false;
    }
    let class = prio >> 13;
    let data = prio & 0x1fff;
    match class {
        0 => data == 0,
        1 | 2 => data <= 7,
        3 => true,
        _ => false,
    }
}

pub fn ioprio_target_ok(which: u64, who: i64, me: u64) -> Result<(), u32> {
    if !(1..=3).contains(&which) {
        return Err(EINVAL);
    }
    let me = me as i64;
    if which == 1 && who != 0 && who != me {
        return Err(ESRCH);
    }
    if which != 1 && who != 0 {
        return Err(ESRCH);
    }
    Ok(())
}

/// ioprio_set(which, who, ioprio)。入出力の優先度は変えず、範囲だけ確かめる。
/// Ref: SRC-LINUX (7.3).
pub fn sys_ioprio_set(
    io: &mut IoPriority,
    me: u64,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let which = get64(env, cx.r_a);
    let who = get64(env, cx.r_b) as i64;
    let prio = get64(env, cx.r_c);
    if let Err(err) = ioprio_target_ok(which, who, me) {
        set64(env, Gpr(0), cx.neg(err));
        return Some(TrapOutcome::Handled);
    }
    if !ioprio_ok(prio) {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    io.prio = prio as u32;
    io.known = true;
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// ioprio_get(which, who)。未設定なら best-effort の 4。
pub fn sys_ioprio_get(
    io: &IoPriority,
    me: u64,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let which = get64(env, cx.r_a);
    let who = get64(env, cx.r_b) as i64;
    if let Err(err) = ioprio_target_ok(which, who, me) {
        set64(env, Gpr(0), cx.neg(err));
        return Some(TrapOutcome::Handled);
    }
    let prio = if io.known {
        u64::from(io.prio)
    } else {
        (2 << 13) | 4
    };
    set64(env, Gpr(0), prio);
    Some(TrapOutcome::Handled)
}
pub fn read_sched_priority(env: &mut BareEnv, addr: u64) -> Option<i32> {
    if addr == 0 {
        return None;
    }
    let mut buf = [0u8; 4];
    if env
        .backend
        .mem
        .read(polyisa_mem::VirtAddr(addr), &mut buf, data_access())
        .is_err()
    {
        return None;
    }
    Some(i32::from_le_bytes(buf))
}
pub fn sys_arch_prctl(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // arch_prctl (x86-64 のみ)。TLS の FS ベース設定を受け付ける。
    // FS ベースは CPU 状態（`CpuState::fs_base`）に置く。
    // Ref: SRC-LINUX (7.3) arch/x86/include/uapi/asm/prctl.h.
    const ARCH_SET_FS: u64 = 0x1002;
    const ARCH_GET_FS: u64 = 0x1003;
    let op = get64(env, cx.r_a);
    if op == ARCH_SET_FS {
        let base = get64(env, cx.r_b);
        env.backend.set(polyisa_guest_x86::sem::fs_base_ref(), base);
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    if op == ARCH_GET_FS {
        let base = env.backend.get(polyisa_guest_x86::sem::fs_base_ref());
        let dst = get64(env, cx.r_b);
        let buf = base.to_le_bytes();
        if env
            .backend
            .mem
            .write(polyisa_mem::VirtAddr(dst), &buf)
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    // XCOMP 系（AMX 等の動的拡張状態の許可）。対応マスクと
    // 許可マスクは CpuState の `xcomp_supp`/`xcomp_perm` にある。
    // Ref: SRC-LINUX (7.3) arch/x86/kernel/fpu/xstate.c.
    const ARCH_GET_XCOMP_SUPP: u64 = 0x1021;
    const ARCH_GET_XCOMP_PERM: u64 = 0x1022;
    const ARCH_REQ_XCOMP_PERM: u64 = 0x1023;
    /// 動的に許可が要る成分の先頭（XTILECFG 以降）。これより
    /// 小さい成分は静的で、要求なしに使える。
    const XFEATURE_FIRST_DYNAMIC: u64 = 16;
    /// 成分番号の上限（XFEATURE_MAX）。
    const XFEATURE_MAX: u64 = 20;
    const XFEATURE_XTILECFG: u64 = 17;
    const XFEATURE_XTILEDATA: u64 = 18;
    const XFEATURE_SCALEDATA: u64 = 20;
    if op == ARCH_GET_XCOMP_SUPP || op == ARCH_GET_XCOMP_PERM {
        let which = if op == ARCH_GET_XCOMP_SUPP {
            polyisa_guest_x86::sem::xcomp_supp_ref()
        } else {
            polyisa_guest_x86::sem::xcomp_perm_ref()
        };
        let v = env.backend.get(which);
        let dst = get64(env, cx.r_b);
        if env
            .backend
            .mem
            .write(polyisa_mem::VirtAddr(dst), &v.to_le_bytes())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    if op == ARCH_REQ_XCOMP_PERM {
        let feature = get64(env, cx.r_b);
        let supp = env.backend.get(polyisa_guest_x86::sem::xcomp_supp_ref());
        let perm = env.backend.get(polyisa_guest_x86::sem::xcomp_perm_ref());
        // Linux の規約: 番号が上限超なら EINVAL、対応外の成分は
        // EOPNOTSUPP。XTILEDATA/SCALEDATA の要求は依存成分もまとめて許可する。
        if feature > XFEATURE_MAX {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let bit = 1u64 << feature;
        if bit & supp == 0 {
            set64(env, Gpr(0), cx.neg(EOPNOTSUPP));
            return Some(TrapOutcome::Handled);
        }
        // XTILEDATA の許可は XTILECFG を、SCALEDATA の許可は
        // XTILECFG/XTILEDATA をまとめて許可する（Linux の facility
        // 単位の再帰要求と同じ効果）。
        let set = if bit == (1 << XFEATURE_XTILEDATA) {
            bit | (1 << XFEATURE_XTILECFG)
        } else if bit == (1 << XFEATURE_SCALEDATA) {
            bit | (1 << XFEATURE_XTILECFG) | (1 << XFEATURE_XTILEDATA)
        } else {
            bit
        };
        env.backend
            .set(polyisa_guest_x86::sem::xcomp_perm_ref(), perm | set);
        // 動的成分の許可は XCR0 にも反映される（実機では XSAVE
        // 領域が広がる）。成分の保存実装がない bit は名前だけの追跡。
        if feature >= XFEATURE_FIRST_DYNAMIC {
            let xcr0 = env.backend.get(polyisa_guest_x86::sem::xcr0_ref());
            env.backend
                .set(polyisa_guest_x86::sem::xcr0_ref(), xcr0 | set);
        }
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), cx.neg(EINVAL));
    Some(TrapOutcome::Handled)
}
pub fn sys_rseq(rseq_addr: &mut u64, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // rseq 領域を記録して 0 を返す。署名検証はしない。
    // rseq_len は 32 (struct rseq) のはずであり、異なる場合は EINVAL.
    // flags は 0 のみ受け付ける。
    const RSEQ_LEN: u64 = 32;
    if get64(env, cx.r_b) != RSEQ_LEN || get64(env, cx.r_c) != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    *rseq_addr = get64(env, cx.r_a);
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_set_robust_list(
    robust_head: &mut u64,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // robust futex リスト先頭を記録して 0 を返す。
    // 長さは struct robust_list_head のはずで、x86-64 は 24 バイト、
    // x86-32・x32（compat）は 12 バイト。異なる場合は EINVAL.
    let want = if cx.is64 && !cx.x32 { 24 } else { 12 };
    if get64(env, cx.r_b) != want {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    *robust_head = get64(env, cx.r_a);
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_sched_getparam(me: u64, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let pid = get64(env, cx.r_a);
    let param = get64(env, cx.r_b);
    if pid != 0 && pid != me {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    if env
        .backend
        .mem
        .write(polyisa_mem::VirtAddr(param), &0i32.to_le_bytes())
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_sched_setparam(me: u64, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sched_setparam(pid, param)。現方針 OTHER の優先度 0 だけ受理する。
    let pid = get64(env, cx.r_a);
    let param = get64(env, cx.r_b);
    if pid != 0 && pid != me {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    let Some(prio) = read_sched_priority(env, param) else {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    };
    if prio != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_sched_getscheduler(me: u64, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // いまの方針は SCHED_OTHER。pid 0 は自分。
    let pid = get64(env, cx.r_a);
    if pid != 0 && pid != me {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_sched_setscheduler(me: u64, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sched_setscheduler(pid, policy, param)。方針は変えず、範囲だけ確かめて 0 を返す。
    let pid = get64(env, cx.r_a);
    let policy = get64(env, cx.r_b);
    let param = get64(env, cx.r_c);
    if pid != 0 && pid != me {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    let Some((min, max)) = sched_priority_bounds(policy) else {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    };
    let Some(prio) = read_sched_priority(env, param) else {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    };
    if prio < min || prio > max {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn host_affinity_mask() -> Vec<u8> {
    let fallback = vec![1, 0, 0, 0, 0, 0, 0, 0];
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return fallback;
    };
    let Some(line) = text
        .lines()
        .find(|l| l.starts_with("Cpus_allowed:") && !l.starts_with("Cpus_allowed_list:"))
    else {
        return fallback;
    };
    let rest = line.split_once(':').map(|(_, r)| r.trim()).unwrap_or("");
    let groups: Vec<&str> = rest
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if groups.is_empty() {
        return fallback;
    }
    let mut bytes = Vec::new();
    let mut bit_at = 0u32;
    for (from_low, group) in groups.iter().rev().enumerate() {
        let Ok(val) = u32::from_str_radix(group, 16) else {
            return fallback;
        };
        let width = if from_low + 1 < groups.len() {
            32
        } else {
            group.len().saturating_mul(4).max(1) as u32
        };
        for b in 0..width {
            if (val >> b) & 1 == 1 {
                let idx = bit_at + b;
                let byte = (idx / 8) as usize;
                if bytes.len() <= byte {
                    bytes.resize(byte + 1, 0);
                }
                bytes[byte] |= 1 << (idx % 8);
            }
        }
        bit_at += width;
    }
    if bytes.is_empty() {
        return fallback;
    }
    while bytes.len() % 8 != 0 {
        bytes.push(0);
    }
    bytes
}
pub fn sys_getpid(me: u64, env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), me);
    Some(TrapOutcome::Handled)
}
pub fn sys_gettid(me: u64, env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // 単一スレッドなので tid は pid と同じ値である。
    set64(env, Gpr(0), me);
    Some(TrapOutcome::Handled)
}
pub fn sys_set_tid_address(me: u64, env: &mut BareEnv, _cx: &SysCtx) -> Option<TrapOutcome> {
    // 本物は clear_child_tid を記録し終了時に書き込む。試作は識別子の返却だけを行う。
    // 単一スレッドなので tid は pid と同じ値である。
    set64(env, Gpr(0), me);
    Some(TrapOutcome::Handled)
}
pub fn sys_getppid(
    procs: &ProcessTable,
    me: u64,
    env: &mut BareEnv,
    _cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 根は親がいないので 0。fork 後の子は親の識別子を返す。
    let ppid = procs.parent_of(ProcessId(me)).map(|id| id.0).unwrap_or(0);
    set64(env, Gpr(0), ppid);
    Some(TrapOutcome::Handled)
}
pub fn sys_getpgid(
    procs: &ProcessTable,
    me: u64,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let pid = get64(env, cx.r_a) as i64;
    if pid < 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let target = ProcessId(if pid == 0 { me } else { pid as u64 });
    match procs.pgid(target) {
        Some(pgid) => set64(env, Gpr(0), pgid),
        None => set64(env, Gpr(0), cx.neg(ESRCH)),
    }
    Some(TrapOutcome::Handled)
}
pub fn sys_setpgid(
    procs: &mut ProcessTable,
    me: u64,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let pid = get64(env, cx.r_a) as i64;
    let pgid = get64(env, cx.r_b) as i64;
    if pid < 0 || pgid < 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let target = ProcessId(if pid == 0 { me } else { pid as u64 });
    let group = if pgid == 0 { target.0 } else { pgid as u64 };
    if procs.pgid(target).is_none() {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    if !procs.owns(ProcessId(me), target) {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    }
    procs.set_pgid(target, group);
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_setsid(
    procs: &mut ProcessTable,
    me: u64,
    env: &mut BareEnv,
    _cx: &SysCtx,
) -> Option<TrapOutcome> {
    // setsid()。自分をプロセスグループの先頭にし、その番号を返す。
    // setsid echo が先にこれを呼ぶ。Ref: SRC-LINUX (7.3).
    let _ = procs.set_pgid(ProcessId(me), me);
    set64(env, Gpr(0), me);
    Some(TrapOutcome::Handled)
}
pub fn sys_sched_setaffinity(me: u64, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sched_setaffinity(pid, len, mask)。空集合と、ホストに無い CPU は EINVAL。
    // CPU は実際には固定しない。taskset が続けて exec できるように 0 を返す。
    // Ref: SRC-LINUX (7.3).
    let pid = get64(env, cx.r_a);
    let len = get64(env, cx.r_b);
    let mask = get64(env, cx.r_c);
    if pid != 0 && pid != me {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    const MAX_MASK: u64 = 65536;
    if len == 0 || !len.is_multiple_of(8) || len > MAX_MASK || mask == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let mut buf = vec![0u8; len as usize];
    if env
        .backend
        .mem
        .read(polyisa_mem::VirtAddr(mask), &mut buf, data_access())
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    let host = host_affinity_mask();
    let mut any = false;
    for (i, byte) in buf.iter().enumerate() {
        if *byte == 0 {
            continue;
        }
        any = true;
        let allowed = host.get(i).copied().unwrap_or(0);
        if byte & !allowed != 0 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
    }
    if !any {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_sched_getaffinity(me: u64, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sched_getaffinity(pid, cpusetsize, mask)。
    // 生の戻り値はコピーしたバイト数。musl は残りを 0 にして利用者へは 0 を返す。
    // 0 を返すとマスク全体が消えるので、バイト数を返す。nproc がビットを数える。
    // Ref: SRC-LINUX (7.3).
    let pid = get64(env, cx.r_a);
    let len = get64(env, cx.r_b);
    let mask = get64(env, cx.r_c);
    if pid != 0 && pid != me {
        set64(env, Gpr(0), cx.neg(ESRCH));
        return Some(TrapOutcome::Handled);
    }
    // nproc は 0x2000 バイトを渡す。それより大きい要求は受けない。
    const MAX_MASK: u64 = 65536;
    if len == 0 || !len.is_multiple_of(8) || len > MAX_MASK || mask == 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let affinity = host_affinity_mask();
    let highest = affinity.iter().rposition(|b| *b != 0).unwrap_or(0) as u64;
    if highest >= len {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // 戻り値はカーネルと同じくマスクのバイト数。バッファの残りは 0 にする。
    // 呼び出し側が戻り値を見ずに len バイトを数えるため。
    let ret = (affinity.len() as u64).min(len);
    let mut buf = vec![0u8; len as usize];
    let n = affinity.len().min(len as usize);
    buf[..n].copy_from_slice(&affinity[..n]);
    if env.backend.mem.write(VirtAddr(mask), &buf).is_err() {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), ret);
    Some(TrapOutcome::Handled)
}

pub fn sys_getegid(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_getgid(env, cx)
}
pub fn sys_geteuid(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_getuid(env, cx)
}
pub fn sys_setgid(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_setuid(env, cx)
}
pub fn sys_setregid(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_setuid(env, cx)
}
pub fn sys_setresgid(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_setuid(env, cx)
}
pub fn sys_setreuid(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_setuid(env, cx)
}
pub fn sys_setresuid(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_setuid(env, cx)
}
