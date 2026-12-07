// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の futex・時刻・タイマ・SysV IPC 系システムコール。
//!
//! futex・nanosleep/clock_nanosleep・clock_gettime・setitimer・POSIX タイマ・shm/sem/msg スタブを扱う実装である。

use super::*;
use crate::TrapOutcome;
use crate::x86::{EAGAIN, EFAULT, EINTR, EINVAL, ETIMEDOUT, SysCtx, data_access, get64, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;

pub(super) fn sys_shmget(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_shmget(env, cx)
}

pub(super) fn sys_shmctl(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_shmctl(env, cx)
}

pub(super) fn sys_semget(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_semget(env, cx)
}

pub(super) fn sys_semctl(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_semctl(env, cx)
}

pub(super) fn sys_msgget(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_msgget(env, cx)
}

pub(super) fn sys_msgctl(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_msgctl(env, cx)
}

pub(super) fn sys_getitimer(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_getitimer(env, cx)
}

pub(super) fn sys_setitimer(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // setitimer(which, new, old)。itimerval は it_interval が先、
    // it_value が後。期限の管理は wait 時計のナノ秒で行い、満了は
    // deliver_pending で SIGALRM 系のシグナルへ変える。
    let which = get64(env, cx.r_a);
    let newp = get64(env, cx.r_b);
    let oldp = get64(env, cx.r_c);
    if which > 2 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let wide = cx.is64;
    let secw = if wide { 8 } else { 4 };
    let now = sys.mono_ns();
    // old へ残り時間を書く。
    if oldp != 0 {
        let mut out = [0u8; 32];
        if let Some((deadline, interval)) = sys.itimer[which as usize] {
            let remain = deadline.saturating_sub(now);
            let iv_sec = interval / 1_000_000_000;
            let iv_usec = (interval % 1_000_000_000) / 1000;
            let v_sec = remain / 1_000_000_000;
            let v_usec = (remain % 1_000_000_000) / 1000;
            let wr = |off: usize, val: u64, out: &mut [u8; 32]| {
                if wide {
                    out[off..off + 8].copy_from_slice(&val.to_le_bytes());
                } else {
                    out[off..off + 4].copy_from_slice(&(val as u32).to_le_bytes());
                }
            };
            wr(0, iv_sec, &mut out);
            wr(secw, iv_usec, &mut out);
            wr(secw * 2, v_sec, &mut out);
            wr(secw * 3, v_usec, &mut out);
        }
        if env
            .backend
            .mem
            .write(VirtAddr(oldp), &out[..secw * 4])
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
    }
    if newp != 0 {
        let mut buf = [0u8; 32];
        if env
            .backend
            .mem
            .read(VirtAddr(newp), &mut buf[..secw * 4], data_access())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        let rd = |off: usize| -> u64 {
            if wide {
                u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
            } else {
                u64::from(u32::from_le_bytes(buf[off..off + 4].try_into().unwrap()))
            }
        };
        let iv = rd(0) * 1_000_000_000 + rd(secw) * 1000;
        let val = rd(secw * 2) * 1_000_000_000 + rd(secw * 3) * 1000;
        sys.itimer[which as usize] = if val == 0 {
            None
        } else {
            Some((now + val, iv))
        };
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_timer_create(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // timer_create(clockid, sigevent, timerid)。SIGEV_SIGNAL(0) だけを
    // 扱う。sigevent は x86-64 で sigev_value(8)+signo(4)+notify(4)。
    // NULL sigevent は signo=SIGALRM の SIGEV_SIGNAL 相当。
    let sevp = get64(env, cx.r_b);
    let timeridp = get64(env, cx.r_c);
    let mut signo = 14u64;
    if sevp != 0 {
        let mut buf = [0u8; 16];
        if env
            .backend
            .mem
            .read(VirtAddr(sevp), &mut buf, data_access())
            .is_err()
        {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        let notify = i32::from_le_bytes(buf[12..16].try_into().unwrap());
        if notify != 0 {
            // SIGEV_THREAD 等は未対応。
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        signo = u64::from(i32::from_le_bytes(buf[8..12].try_into().unwrap()) as u32);
    }
    if signo == 0 || signo > 64 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // 空きスロットを探す。なければ伸ばす。
    let slot = sys
        .posix_timers
        .iter()
        .position(Option::is_none)
        .unwrap_or_else(|| {
            sys.posix_timers.push(None);
            sys.posix_timers.len() - 1
        });
    sys.posix_timers[slot] = Some((signo, u64::MAX, 0));
    if env
        .backend
        .mem
        .write(VirtAddr(timeridp), &(slot as u32).to_le_bytes())
        .is_err()
    {
        sys.posix_timers[slot] = None;
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_timer_settime(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // timer_settime(id, flags, new, old)。itimerspec は interval が先。
    // flags & TIMER_ABSTIME は未対応で EINVAL にせず絶対時刻として扱う近似。
    let id = get64(env, cx.r_a) as usize;
    let newp = get64(env, cx.r_c);
    if id >= sys.posix_timers.len() || sys.posix_timers[id].is_none() {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let mut buf = [0u8; 32];
    if env
        .backend
        .mem
        .read(VirtAddr(newp), &mut buf, data_access())
        .is_err()
    {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    let rd = |off: usize| u64::from_le_bytes(buf[off..off + 8].try_into().unwrap());
    let iv = rd(0) * 1_000_000_000 + rd(8);
    let val = rd(16) * 1_000_000_000 + rd(24);
    let now = sys.mono_ns();
    let Some((signo, _, _)) = sys.posix_timers[id] else {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    };
    sys.posix_timers[id] = if val == 0 {
        Some((signo, u64::MAX, 0))
    } else {
        Some((signo, now + val, iv))
    };
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_timer_delete(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let id = get64(env, cx.r_a) as usize;
    if id >= sys.posix_timers.len() || sys.posix_timers[id].is_none() {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    sys.posix_timers[id] = None;
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_adjtimex(
    _sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_adjtimex(env, cx)
}

/// i386 の time64 syscall なら真。timespec の語幅が 64 ビットに変わる。
pub(super) fn is_time64_call(env: &mut BareEnv) -> bool {
    matches!(
        get64(env, Gpr(0)),
        crate::x86_32::CLOCK_GETTIME64
            | crate::x86_32::CLOCK_GETRES_TIME64
            | crate::x86_32::CLOCK_NANOSLEEP_TIME64
            | crate::x86_32::TIMERFD_GETTIME64
            | crate::x86_32::TIMERFD_SETTIME64
            | crate::x86_32::PSELECT6_TIME64
            | crate::x86_32::PPOLL_TIME64
            | crate::x86_32::RT_SIGTIMEDWAIT_TIME64
            | crate::x86_32::FUTEX_TIME64
    )
}

/// timespec を読む。戻り値は (sec, nsec)。読めなければ None。
pub(super) fn read_timespec(sys: &Linux, env: &mut BareEnv, ptr: u64) -> Option<(i64, i64)> {
    let wide = (sys.is64 && !sys.x32) || (!sys.is64 && is_time64_call(env));
    let len = if wide { 16 } else { 8 };
    let mut buf = [0u8; 16];
    env.backend
        .mem
        .read(VirtAddr(ptr), &mut buf[..len], data_access())
        .ok()?;
    let (sec, nsec) = if wide {
        (
            i64::from_le_bytes(buf[..8].try_into().unwrap()),
            i64::from_le_bytes(buf[8..16].try_into().unwrap()),
        )
    } else {
        (
            i64::from(i32::from_le_bytes(buf[..4].try_into().unwrap())),
            i64::from(i32::from_le_bytes(buf[4..8].try_into().unwrap())),
        )
    };
    Some((sec, nsec))
}

/// REALTIME の絶対時刻 ns を wait 時計の期限へ換算する。
/// REALTIME は MONOTONIC と同じ速さで進み、差は基底 946688400 秒で一定。
pub(super) fn realtime_to_waitclock(sys: &mut Linux, rt_ns: i128) -> u64 {
    const REALTIME_BASE_NS: i128 = 946_688_400 * 1_000_000_000;
    mono_to_waitclock(sys, rt_ns - REALTIME_BASE_NS)
}

/// MONOTONIC(mono_start 起点)の絶対時刻 ns を wait 時計の期限へ換算する。
/// 二つの時計は同じ速さで進み、起点 inst の差だけずれるので一度だけ補正する。
pub(super) fn mono_to_waitclock(sys: &mut Linux, mono_ns_abs: i128) -> u64 {
    let now = sys.mono_ns();
    let report_start = *sys.mono_start.get_or_insert_with(std::time::Instant::now);
    let report_now = report_start.elapsed().as_nanos() as i128;
    let offset = now as i128 - report_now;
    (mono_ns_abs + offset).max(0) as u64
}

/// futex。WAIT/WAKE に加えてタイムアウトと WAIT/WAKE_BITSET を持つ。
/// CLONE_VM のスレッドはアドレス空間を共有するので、ゲスト仮想アドレスが
/// そのまま待ち合わせのキーになる。シグナル中断は EINTR で返し、
/// タイムアウトは wait 時計の絶対期限へ換算して覚える。
pub(super) fn sys_futex(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    const FUTEX_WAIT: u64 = 0;
    const FUTEX_WAKE: u64 = 1;
    const FUTEX_REQUEUE: u64 = 3;
    const FUTEX_CMP_REQUEUE: u64 = 4;
    const FUTEX_WAIT_BITSET: u64 = 9;
    const FUTEX_WAKE_BITSET: u64 = 10;
    const FUTEX_CLOCK_REALTIME: u64 = 256;
    let uaddr = get64(env, cx.r_a);
    let raw_op = get64(env, cx.r_b);
    let op = raw_op & 0x7f; // PRIVATE フラグを外す
    let clock_rt = raw_op & FUTEX_CLOCK_REALTIME != 0;
    let val = get64(env, cx.r_c) as u32;
    let timeout_ptr = get64(env, cx.r_d);
    let bitset_arg = get64(env, cx.r_f) as u32;
    match op {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if op == FUTEX_WAIT_BITSET {
                bitset_arg
            } else {
                u32::MAX
            };
            if bitset == 0 {
                set64(env, Gpr(0), cx.neg(EINVAL));
                return Some(TrapOutcome::Handled);
            }
            // wake・期限切れ・シグナル後の再実行。待ちへ入った記憶が
            // あるときは原因に応じて完了する。
            if sys.futex_wait == Some(uaddr) {
                let deadline = sys.futex_deadline;
                sys.futex_wait = None;
                sys.futex_deadline = None;
                sys.fd_wait = None;
                sys.fd_wait_prev = None;
                // 配送可能シグナルがあれば EINTR。futex はカーネルが
                // 再開しないので SA_RESTART でもユーザへ EINTR が見える。
                if sys.effective_pending() & !sys.sig_mask != 0
                    && sys.interrupt_blocked_syscall(env, cx.neg(EINTR), false)
                {
                    return Some(TrapOutcome::Handled);
                }
                let now = sys.mono_ns();
                if deadline.is_some_and(|dl| now >= dl) {
                    set64(env, Gpr(0), cx.neg(ETIMEDOUT));
                    sys.advance_past_syscall(env);
                    return Some(TrapOutcome::Handled);
                }
                set64(env, Gpr(0), 0);
                return Some(TrapOutcome::Handled);
            }
            sys.futex_wait = None;
            sys.futex_deadline = None;
            let mut buf = [0u8; 4];
            if env
                .backend
                .mem
                .read(VirtAddr(uaddr), &mut buf, data_access())
                .is_err()
            {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            if u32::from_le_bytes(buf) != val {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                return Some(TrapOutcome::Handled);
            }
            // 期限の解釈。WAIT_BITSET は REALTIME 絶対時刻、WAIT は
            // 相対時刻。WAIT に CLOCK_REALTIME フラグがあるときも
            // REALTIME 絶対時刻とみなす。
            let deadline = if timeout_ptr == 0 {
                None
            } else {
                let Some((sec, nsec)) = read_timespec(sys, env, timeout_ptr) else {
                    set64(env, Gpr(0), cx.neg(EFAULT));
                    return Some(TrapOutcome::Handled);
                };
                if !(0..1_000_000_000).contains(&nsec) {
                    set64(env, Gpr(0), cx.neg(EINVAL));
                    return Some(TrapOutcome::Handled);
                }
                let ns = (sec as i128) * 1_000_000_000 + nsec as i128;
                let absolute = op == FUTEX_WAIT_BITSET || clock_rt;
                if absolute {
                    // FUTEX_WAIT_BITSET の絶対時刻は CLOCK_REALTIME フラグが
                    // なければ CLOCK_MONOTONIC 基準(futex(2))。Rust std の
                    // parker は MONOTONIC 絶対時刻で眠るので、REALTIME へ
                    // 誤読すると期限が基底分だけ過去へ倒れて即時 ETIMEDOUT
                    // の spin になる(emu 内 mpsc recv_timeout が5秒間
                    // CPU を回し続けた原因)。
                    if clock_rt {
                        Some(realtime_to_waitclock(sys, ns))
                    } else {
                        Some(mono_to_waitclock(sys, ns))
                    }
                } else {
                    if sec < 0 {
                        set64(env, Gpr(0), cx.neg(EINVAL));
                        return Some(TrapOutcome::Handled);
                    }
                    Some(sys.mono_ns().saturating_add(ns.max(0) as u64))
                }
            };
            // 既に期限が過ぎていれば眠らず ETIMEDOUT。
            if deadline.is_some_and(|dl| sys.mono_ns() >= dl) {
                set64(env, Gpr(0), cx.neg(ETIMEDOUT));
                return Some(TrapOutcome::Handled);
            }
            let pid = sys.ensure_self();
            sys.futex_wait = Some(uaddr);
            sys.futex_deadline = deadline;
            if let Some(dl) = deadline {
                // 期限切れでの起床は fd 待ちの掃討系統に乗せる。
                sys.fd_wait = Some(crate::sock::Wait {
                    fds: Vec::new(),
                    deadline: Some(dl),
                });
            }
            sys.queue.0.borrow_mut().meta.block(
                polyisa_kernel::ThreadId(pid.0),
                polyisa_kernel::ThreadWait::Futex {
                    addr: uaddr,
                    bitset,
                },
            );
            Some(TrapOutcome::Blocked)
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bits = if op == FUTEX_WAKE_BITSET {
                bitset_arg
            } else {
                u32::MAX
            };
            if bits == 0 {
                set64(env, Gpr(0), cx.neg(EINVAL));
                return Some(TrapOutcome::Handled);
            }
            let n = sys
                .queue
                .0
                .borrow_mut()
                .meta
                .unblock_futex(uaddr, val, bits);
            set64(env, Gpr(0), u64::from(n));
            Some(TrapOutcome::Handled)
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            // REQUEUE は第4引数が timeout ではなく val2（移す数の上限）、
            // 第5引数が uaddr2、CMP_REQUEUE は第6引数が val3 になる。
            let val2 = timeout_ptr as u32;
            let uaddr2 = get64(env, cx.r_e);
            if op == FUTEX_CMP_REQUEUE {
                let mut buf = [0u8; 4];
                if env
                    .backend
                    .mem
                    .read(VirtAddr(uaddr), &mut buf, data_access())
                    .is_err()
                {
                    set64(env, Gpr(0), cx.neg(EFAULT));
                    return Some(TrapOutcome::Handled);
                }
                if u32::from_le_bytes(buf) != bitset_arg {
                    set64(env, Gpr(0), cx.neg(EAGAIN));
                    return Some(TrapOutcome::Handled);
                }
            }
            let n = sys
                .queue
                .0
                .borrow_mut()
                .meta
                .requeue_futex(uaddr, uaddr2, val, val2);
            set64(env, Gpr(0), u64::from(n));
            Some(TrapOutcome::Handled)
        }
        _ => Some(TrapOutcome::Unimplemented),
    }
}

pub(super) fn sys_time(_sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_time(env, cx)
}

pub(super) fn sleep_result(cx: &SysCtx, errno: u32, positive: bool) -> u64 {
    if positive {
        u64::from(errno)
    } else {
        cx.neg(errno)
    }
}

pub(super) fn sys_nanosleep(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let req = get64(env, cx.r_a);
    let rem = get64(env, cx.r_b);
    nanosleep_impl(sys, env, cx, req, rem, false, false)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn nanosleep_impl(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    req: u64,
    rem: u64,
    abstime: bool,
    positive_errno: bool,
) -> Option<TrapOutcome> {
    // nanosleep/clock_nanosleep の共通部。タイマ待ちとして block し、
    // 期限満了後の syscall 再実行で 0 を返す。シグナルに割り込まれた
    // 場合は SA_RESTART でも再開せず EINTR にし、relative sleep では
    // rem があれば残り時間を書く。
    if req == 0 {
        set64(env, Gpr(0), sleep_result(cx, EFAULT, positive_errno));
        return Some(TrapOutcome::Handled);
    }
    let wide = (sys.is64 && !sys.x32) || (!sys.is64 && is_time64_call(env));
    let len = if wide { 16 } else { 8 };
    let mut buf = [0u8; 16];
    if env
        .backend
        .mem
        .read(VirtAddr(req), &mut buf[..len], data_access())
        .is_err()
    {
        set64(env, Gpr(0), sleep_result(cx, EFAULT, positive_errno));
        return Some(TrapOutcome::Handled);
    }
    let (sec, nsec) = if wide {
        (
            i64::from_le_bytes(buf[..8].try_into().unwrap()),
            i64::from_le_bytes(buf[8..16].try_into().unwrap()),
        )
    } else {
        (
            i64::from(i32::from_le_bytes(buf[..4].try_into().unwrap())),
            i64::from(i32::from_le_bytes(buf[4..8].try_into().unwrap())),
        )
    };
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        set64(env, Gpr(0), sleep_result(cx, EINVAL, positive_errno));
        return Some(TrapOutcome::Handled);
    }
    let duration = (sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(nsec as u64);
    if !abstime && duration == 0 {
        sys.sleep_deadline = None;
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let now = sys.mono_ns();
    let initial_deadline = if abstime {
        // clock_gettime(CLOCK_MONOTONIC) は mono_start 起点、fd 待ちは
        // wait_start 起点。両方とも同じ速さで進むので差分を一度だけ換算する。
        let report_start = *sys.mono_start.get_or_insert_with(std::time::Instant::now);
        let report_now = report_start.elapsed().as_nanos() as i128;
        let offset = now as i128 - report_now;
        (duration as i128 + offset).max(0) as u64
    } else {
        now.saturating_add(duration)
    };
    let deadline = sys.sleep_deadline.unwrap_or(initial_deadline);
    if now >= deadline {
        sys.sleep_deadline = None;
        sys.fd_wait = None;
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }

    // 配送可能シグナルがあれば rem を書いて EINTR コンテキストを作る。
    let interrupting = sys.effective_pending() & !sys.sig_mask != 0;
    if interrupting {
        let left = deadline.saturating_sub(now);
        if rem != 0 && !abstime {
            let out = if wide {
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&(left / 1_000_000_000).to_le_bytes());
                b[8..].copy_from_slice(&(left % 1_000_000_000).to_le_bytes());
                b.to_vec()
            } else {
                let mut b = [0u8; 8];
                b[..4].copy_from_slice(&((left / 1_000_000_000) as u32).to_le_bytes());
                b[4..].copy_from_slice(&((left % 1_000_000_000) as u32).to_le_bytes());
                b.to_vec()
            };
            if env.backend.mem.write(VirtAddr(rem), &out).is_err() {
                set64(env, Gpr(0), sleep_result(cx, EFAULT, positive_errno));
                sys.advance_past_syscall(env);
                return Some(TrapOutcome::Handled);
            }
        }
        sys.sleep_deadline = None;
        sys.fd_wait = None;
        sys.fd_wait_prev = None;
        let id = sys.ensure_self();
        sys.queue
            .0
            .borrow_mut()
            .meta
            .unblock(polyisa_kernel::ThreadId(id.0));
        if sys.interrupt_blocked_syscall(env, sleep_result(cx, EINTR, positive_errno), false) {
            return Some(TrapOutcome::Handled);
        }
    }

    let id = sys.ensure_self();
    sys.sleep_deadline = Some(deadline);
    sys.fd_wait = Some(crate::sock::Wait {
        fds: Vec::new(),
        deadline: Some(deadline),
    });
    sys.queue.0.borrow_mut().meta.block(
        polyisa_kernel::ThreadId(id.0),
        polyisa_kernel::ThreadWait::Timer,
    );
    Some(TrapOutcome::Blocked)
}

pub(super) fn sys_clock_nanosleep(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // clock_nanosleep(clockid, flags, req, rem)。CLOCK_REALTIME と
    // MONOTONIC を受け、TIMER_ABSTIME はゲストの monotonic 時計へ換算する。
    // clock_nanosleep は errno を負ではなく正の値で返す。
    let clockid = get64(env, cx.r_a);
    let flags = get64(env, cx.r_b);
    if clockid > 1 || flags & !1 != 0 {
        set64(env, Gpr(0), u64::from(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let req = get64(env, cx.r_c);
    let rem = get64(env, cx.r_d);
    nanosleep_impl(sys, env, cx, req, rem, flags & 1 != 0, true)
}

pub(super) fn sys_gettimeofday(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    crate::x86::sys_gettimeofday(&mut sys.mono_start, env, cx)
}

pub(super) fn sys_clock_gettime(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    crate::x86::sys_clock_gettime(&mut sys.mono_start, env, cx)
}
