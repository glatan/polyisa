// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux のメモリ・時刻・システム情報系システムコール（無状態ハンドラ）。
//!
//! `brk`/vsyscall・時刻/タイマ・乱数・資源上限・SysV IPC 等のスタブを扱う実装である。

use super::*;
use crate::TrapOutcome;
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;

/// socket 系。[ユーザーモード](../../../docs/architecture/os-layer.md) の
/// 「Linux のシステムコールの実装の段階」の段階 5（ネットワークと待ち合わせ）までの
/// 暫定で常に EPERM。失敗形のアプレット合わせに使う。
pub fn sys_socket(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

/// socketpair。`sys_socket` に委ねる。
pub fn sys_socketpair(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

/// bind。`sys_socket` に委ねる。
pub fn sys_bind(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

/// connect。`sys_socket` に委ねる。
pub fn sys_connect(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

/// sendto。`sys_socket` に委ねる。
pub fn sys_sendto(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

/// recvfrom。`sys_socket` に委ねる。
pub fn sys_recvfrom(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

/// getsockname。`sys_socket` に委ねる。
pub fn sys_getsockname(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

// 状態を持たないシステムコールの実体。`cli` は適合層で呼ぶ。

pub fn sys_clock_nanosleep(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // clock_nanosleep(clock_id, flags, req, rem)。試作では待たずに 0 を返す。
    // clock_id は CLOCK_REALTIME(0)/MONOTONIC(1) のみ受け付ける。
    let clock_id = get64(env, cx.r_a);
    if clock_id > 1 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_mprotect(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // mprotect(addr, len, prot)。prot を Perms に写して mem.protect
    // へ流す。Rust の thread stack は PROT_NONE 予約+guard を残す
    // 使い方なので、guard 検出が効くように実権限を変える。
    use polyisa_mem::{PAGE_SIZE, Perms, VirtAddr};
    let addr = get64(env, cx.r_a);
    let len = if cx.is64 {
        get64(env, Gpr(6))
    } else {
        u64::from(env.backend.get(Gpr(1).state()))
    };
    let prot = get64(env, cx.r_c);
    if len == 0 || !addr.is_multiple_of(PAGE_SIZE) {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // PROT_READ=1 WRITE=2 EXEC=4（x86-64 ABI）。
    let perms = Perms(
        (if prot & 1 != 0 { Perms::R.0 } else { 0 })
            | (if prot & 2 != 0 { Perms::W.0 } else { 0 })
            | (if prot & 4 != 0 { Perms::X.0 } else { 0 }),
    );
    let count = len.div_ceil(PAGE_SIZE);
    match env.backend.mem.protect(VirtAddr(addr), count, perms) {
        Ok(()) => set64(env, Gpr(0), 0),
        Err(_) => set64(env, Gpr(0), cx.neg(ENOMEM)),
    }
    Some(TrapOutcome::Handled)
}

pub fn sys_msgctl(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(EINVAL));
    Some(TrapOutcome::Handled)
}

pub fn sys_msgget(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(ENOENT));
    Some(TrapOutcome::Handled)
}

pub fn sys_munmap(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // munmap(addr, len)。ページ単位で写像を解除する。thread stack の
    // 終了時解放や guard 縮小が効くように実解除する。
    use polyisa_mem::{PAGE_SIZE, VirtAddr};
    let addr = get64(env, cx.r_a);
    let len = get64(env, cx.r_b);
    if len == 0 || !addr.is_multiple_of(PAGE_SIZE) {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let count = len.div_ceil(PAGE_SIZE);
    env.backend.mem.unmap(VirtAddr(addr), count);
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn sys_pivot_root(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_reboot(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // reboot。権限がなく常に EPERM。halt / poweroff / reboot アプレットが呼ぶ。
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_semctl(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(EINVAL));
    Some(TrapOutcome::Handled)
}

pub fn sys_semget(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(ENOENT));
    Some(TrapOutcome::Handled)
}

pub fn sys_shmctl(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(EINVAL));
    Some(TrapOutcome::Handled)
}

pub fn sys_shmget(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // shmget。セグメントは持たず ENOENT。ipcrm -M が呼ぶ。
    set64(env, Gpr(0), cx.neg(ENOENT));
    Some(TrapOutcome::Handled)
}

pub fn sys_swapoff(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_swapon(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_sysfs(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sysfs（廃止）。常に EINVAL。wall が呼ぶことがある。
    set64(env, Gpr(0), cx.neg(EINVAL));
    Some(TrapOutcome::Handled)
}

pub fn sys_adjtimex(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // adjtimex(timex)。時計は動かさず、バッファがあれば 0 埋めして成功する。
    let addr = get64(env, cx.r_a);
    if addr != 0 {
        let zeros = [0u8; 208];
        if env.backend.mem.write(VirtAddr(addr), &zeros).is_err() {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_getitimer(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // getitimer(which, curr). ゼロの itimerval を書く。
    let curr = get64(env, cx.r_b);
    if curr != 0 {
        let zeros = [0u8; 32];
        if env.backend.mem.write(VirtAddr(curr), &zeros).is_err() {
            return Some(TrapOutcome::Unimplemented);
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_getrandom(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // getrandom(buf, len, flags)。/dev/urandom から供給する。
    // flags は GRND_NONBLOCK(1)/GRND_RANDOM(2)/GRND_INSECURE(4) のみ受け付ける。
    let buf = get64(env, cx.r_a);
    let len = get64(env, cx.r_b);
    let flags = get64(env, cx.r_c);
    if flags & !7 != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // 拡張しすぎは失敗扱い (0 を返す)。
    const MAX_GETRANDOM: u64 = 256 * 1024;
    if len > MAX_GETRANDOM {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // ホストの /dev/urandom から供給する。読めない環境では
    // xorshift の簡易乱数に落とす（entropy の質はエミュレーション
    // 用途では問わないが、0 埋めでは hashmap seed 等が退化する）。
    let mut data = vec![0u8; len as usize];
    // 診断: POLYISA_RNG_SEED があれば /dev/urandom を使わず固定シードの
    // xorshift で埋める。interp と jit でゲストの乱数利用（HashMap シード等）を
    // 一致させ、write ストリームの diff から乱数由来のノイズを除くため。
    let det = std::env::var_os("POLYISA_RNG_SEED").is_some();
    if det {
        use std::sync::atomic::{AtomicU64, Ordering};
        static X: AtomicU64 = AtomicU64::new(0x2545_f491_4f6c_dd1d);
        for b in data.iter_mut() {
            let mut x = X.load(Ordering::Relaxed);
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            X.store(x, Ordering::Relaxed);
            *b = x as u8;
        }
    }
    let filled = det
        || std::fs::File::open("/dev/urandom")
            .and_then(|mut f| {
                use std::io::Read;
                f.read_exact(&mut data)
            })
            .is_ok();
    if !filled {
        let mut x = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x2545_f491_4f6c_dd1d)
            | 1;
        for b in data.iter_mut() {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            *b = x as u8;
        }
    }
    if len != 0
        && env
            .backend
            .mem
            .write(polyisa_mem::VirtAddr(buf), &data)
            .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), len);
    Some(TrapOutcome::Handled)
}
pub fn sys_nanosleep(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // nanosleep(req, rem)。req の timespec を読んで、不正なら EINVAL。
    // 試作では待たずに 0 を返す。sleep 0 はこれで正しい。
    // Ref: SRC-LINUX (7.3).
    let req = get64(env, cx.r_a);
    if req == 0 {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    let mut buf = [0u8; 16];
    if env
        .backend
        .mem
        .read(VirtAddr(req), &mut buf, data_access())
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    let sec = i64::from_le_bytes(buf[..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(buf[8..].try_into().unwrap());
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_prlimit64(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // prlimit64(pid, resource, new_limit, old_limit)。
    // 試作では new_limit の設定は無視し、old_limit には無制限を書く。
    // resource は 0..16 (RLIM_NLIMITS) のみ受け付ける。
    const RLIM_NLIMITS: u64 = 16;
    const RLIM_INFINITY: u64 = 0xffff_ffff_ffff_ffff;
    let resource = get64(env, cx.r_b);
    if resource >= RLIM_NLIMITS {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let old_limit = get64(env, cx.r_d);
    if old_limit != 0 {
        let buf = RLIM_INFINITY.to_le_bytes();
        // rlim_cur (8B) + rlim_max (8B) = 16B.
        let mut both = [0u8; 16];
        both[..8].copy_from_slice(&buf);
        both[8..].copy_from_slice(&buf);
        if env
            .backend
            .mem
            .write(polyisa_mem::VirtAddr(old_limit), &both)
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_setitimer(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // setitimer(which, new, old)。タイマーは動かさず、old があればゼロを書く。
    let old = get64(env, cx.r_c);
    if old != 0 {
        let zeros = [0u8; 32];
        if env.backend.mem.write(VirtAddr(old), &zeros).is_err() {
            return Some(TrapOutcome::Unimplemented);
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_sysinfo(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sysinfo(info)。メモリと稼働時間はゲストの固定値。free / uptime が読む。
    // 配置は UAPI の struct sysinfo（x86-64 で 112 バイト）。Ref: SRC-LINUX (7.3).
    let buf = get64(env, cx.r_a);
    if buf == 0 {
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    let mut out = [0u8; 112];
    // uptime = 3600 秒。
    out[0..8].copy_from_slice(&3600i64.to_le_bytes());
    // totalram = 1 GiB、freeram = 512 MiB、mem_unit = 1。
    out[32..40].copy_from_slice(&(1024u64 * 1024 * 1024).to_le_bytes());
    out[40..48].copy_from_slice(&(512u64 * 1024 * 1024).to_le_bytes());
    // procs = 1。
    out[80..82].copy_from_slice(&1u16.to_le_bytes());
    out[104..108].copy_from_slice(&1u32.to_le_bytes());
    if env.backend.mem.write(VirtAddr(buf), &out).is_err() {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
pub fn sys_syslog(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // syslog / klogctl。リングバッファは固定の 1 行。dmesg が読む。
    // type: 3=READ_ALL, 2=READ, 4=READ_CLEAR, 10=SIZE_BUFFER。Ref: SRC-LINUX (7.3).
    const MSG: &[u8] = b"[    0.000000] polyisa\n";
    let typ = get64(env, cx.r_a) as i32;
    let buf = get64(env, cx.r_b);
    let len = get64(env, cx.r_c) as i64;
    if typ == 10 {
        set64(env, Gpr(0), MSG.len() as u64);
        return Some(TrapOutcome::Handled);
    }
    if matches!(typ, 2..=4) {
        if len < 0 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        if buf == 0 {
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
        let n = core::cmp::min(MSG.len(), len as usize);
        if env.backend.mem.write(VirtAddr(buf), &MSG[..n]).is_err() {
            return Some(TrapOutcome::Unimplemented);
        }
        set64(env, Gpr(0), n as u64);
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}
pub fn sys_time(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // time(tloc)。CLOCK_REALTIME と同じ固定値（2000-01-01 01:00:00 UTC）を返す。
    // 設計（ユーザーモード「時計と乱数」）のとおり既定は仮想時刻であり、
    // ホストの実時間は使わない。tloc!=NULL なら書き込む。
    let tloc = get64(env, cx.r_a);
    let secs = 946_688_400i64;
    if tloc != 0
        && env
            .backend
            .mem
            .write(VirtAddr(tloc), &secs.to_le_bytes())
            .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), secs as u64);
    Some(TrapOutcome::Handled)
}
pub fn sys_uname(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // uname(buf)。struct utsname (65B x 6、domainname 含む) を固定値で埋めて 0 を返す。
    // Ref: SRC-LINUX (7.3).
    let buf = get64(env, cx.r_a);
    let fields: [&[u8]; 6] = [
        b"Linux",
        b"localhost",
        b"6.0.0",
        b"#1",
        b"x86_64",
        b"localdomain",
    ];
    let mut out = [0u8; 65 * 6];
    for (i, f) in fields.iter().enumerate() {
        let base = i * 65;
        out[base..base + f.len()].copy_from_slice(f);
    }
    if env.backend.mem.write(VirtAddr(buf), &out).is_err() {
        return Some(TrapOutcome::Unimplemented);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}
/// gettimeofday(tv, tz)。CLOCK_REALTIME と同じ時刻を返す。
/// i386 は {i32 sec, i32 usec} の8B、x86-64 は {i64,i64} の16B を書く。
/// Ref: SRC-LINUX (7.3).
pub fn sys_gettimeofday(
    mono: &mut Option<std::time::Instant>,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let tv = get64(env, cx.r_a);
    if tv != 0 {
        let start = *mono.get_or_insert_with(std::time::Instant::now);
        let elapsed = start.elapsed();
        let secs = 946_688_400i64 + elapsed.as_secs() as i64;
        let usec = elapsed.subsec_micros() as i64;
        let buf: Vec<u8> = if cx.is64 {
            let mut v = Vec::with_capacity(16);
            v.extend_from_slice(&secs.to_le_bytes());
            v.extend_from_slice(&usec.to_le_bytes());
            v
        } else {
            let mut v = Vec::with_capacity(8);
            v.extend_from_slice(&(secs as i32).to_le_bytes());
            v.extend_from_slice(&(usec as i32).to_le_bytes());
            v
        };
        if env.backend.mem.write(VirtAddr(tv), &buf).is_err() {
            return Some(TrapOutcome::Unimplemented);
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// getcpu(cpu, node, tcache)。仮想 CPU 0・ノード 0 を書き込む。
/// tcache（第3引数）は未使用。Ref: SRC-LINUX (7.3)。
pub fn sys_getcpu(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    for p in [get64(env, cx.r_a), get64(env, cx.r_b)] {
        if p != 0
            && env
                .backend
                .mem
                .write(VirtAddr(p), &0u32.to_le_bytes())
                .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

/// vsyscall ページの配置先。実機は 0xffffffffff600000 台だが、
/// eip を 32 ビットで持つモデルでは下位番地に写像する。
pub const VSYSCALL_ADDR: u64 = 0xff60_0000;

/// x86-64 の vsyscall ページを写像する。gettimeofday(96)・
/// time(201)・getcpu(309) の各入口に `mov eax, nr; syscall; ret`
/// のスタブを置き、call で飛んできた呼び出しを OS パーソナリティへ
/// 回す（i386 の VSYS_ADDR スタブと同じ仕組み）。
/// x32 でも同じページが見えるので同様に写像してよい。
// Ref: SRC-LINUX arch/x86/entry/vsyscall/vsyscall_64.c。
pub fn map_vsyscall_page(mem: &mut polyisa_mem::AddressSpace) -> Result<(), polyisa_mem::MemError> {
    use polyisa_mem::Perms;
    mem.map(
        VirtAddr(VSYSCALL_ADDR),
        1,
        Perms(Perms::R.0 | Perms::W.0 | Perms::X.0),
    )?;
    for (off, nr) in [(0u64, 96u32), (0x400, 201), (0x800, 309)] {
        let mut stub = Vec::with_capacity(8);
        stub.push(0xB8); // mov eax, imm32
        stub.extend_from_slice(&nr.to_le_bytes());
        stub.extend_from_slice(&[0x0F, 0x05, 0xC3]); // syscall; ret
        mem.write(VirtAddr(VSYSCALL_ADDR + off), &stub)?;
    }
    Ok(())
}
/// clock_gettime 相当の時刻取得。MONOTONIC の起点は呼び出し側が保持する。
pub fn sys_clock_gettime(
    mono: &mut Option<std::time::Instant>,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // clock_gettime(clk_id, tp)。
    // REALTIME は uptime の表示を安定させるため 2000-01-01 01:00:00 UTC 固定。
    // MONOTONIC は起動からの経過で進め、時刻待ちループが止まらないようにする。
    let clk = get64(env, cx.r_a);
    let tp = get64(env, cx.r_b);
    if tp != 0 {
        let start = *mono.get_or_insert_with(std::time::Instant::now);
        let real = start.elapsed();
        // 診断: POLYISA_DETTIME があれば時刻を実時間ではなく呼び出し回数で
        // 決定的に進める。interp（低速）と jit（高速）で同じ時刻進行に
        // なり、時刻依存の挙動（timedwait やスケジューリング）を両者で一致させる。
        // 不具合が実行の正確性ではなくタイミング依存かを切り分けるために使う。
        let elapsed = if std::env::var_os("POLYISA_DETTIME").is_some() {
            use std::sync::atomic::{AtomicU64, Ordering};
            static NS: AtomicU64 = AtomicU64::new(0);
            // 1 呼び出しごとに 1ms 進める。timedwait が進むだけ進めばよい。
            let ns = NS.fetch_add(1_000_000, Ordering::Relaxed);
            std::time::Duration::from_nanos(ns)
        } else {
            real
        };
        let (sec, nsec) = if clk == 0 {
            // CLOCK_REALTIME。2000-01-01 01:00:00 UTC を基底に、
            // MONOTONIC と同じ速さで進める。cond の timedwait が
            // 絶対時刻で眠れるように、凍結はしない。
            (
                946_688_400i64 + elapsed.as_secs() as i64,
                elapsed.subsec_nanos() as i64,
            )
        } else {
            // CLOCK_MONOTONIC(1) ほか。PROCESS/THREAD_CPUTIME(2/3) も
            // ここに含め、ゲスト実行の起点からの経過で近似する。
            // emulator はアイドル待ちとゲスト実行を区別しない。
            // 未知の clockid も従来通りこの近似で返す。
            (elapsed.as_secs() as i64, elapsed.subsec_nanos() as i64)
        };
        // timespec の語幅。x86-64/x32 と i386 time64 は 64+64、
        // i386 の旧 clock_gettime は 32+32。
        let time64 = matches!(
            get64(env, Gpr(0)),
            crate::x86_32::CLOCK_GETTIME64 | crate::x86_32::CLOCK_GETRES_TIME64
        );
        let wide = (cx.is64 && !cx.x32) || (!cx.is64 && time64);
        let mut both = [0u8; 16];
        if wide {
            both[..8].copy_from_slice(&sec.to_le_bytes());
            both[8..].copy_from_slice(&nsec.to_le_bytes());
        } else {
            both[..4].copy_from_slice(&(sec as i32).to_le_bytes());
            both[4..8].copy_from_slice(&(nsec as i32).to_le_bytes());
        }
        let len = if wide { 16 } else { 8 };
        if env.backend.mem.write(VirtAddr(tp), &both[..len]).is_err() {
            return Some(TrapOutcome::Unimplemented);
        }
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub fn module_eperm(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // モジュールは扱わず常に EPERM。insmod / rmmod が呼ぶ。
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

pub fn sys_init_module(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    module_eperm(env, cx)
}

pub fn sys_delete_module(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    module_eperm(env, cx)
}

pub fn sys_finit_module(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    module_eperm(env, cx)
}
/// start 以降で count ページ連続の空きを探す。見つからなければ None.
/// brk 縮小で残った写像や固定写像の上書きを避ける first-fit.
/// MAP_FIXED でない mmap は空きを選ぶ (Ref: SRC-LINUX (7.3)).
pub fn find_free_run(env: &BareEnv, start: u64, count: u64) -> Option<u64> {
    use polyisa_mem::{PAGE_SIZE, PageNo};
    // 走査上限（4GB 分）。通常は先頭で見つかる。
    const SCAN_CAP_PAGES: u64 = 1 << 20;
    let mut base = start.next_multiple_of(PAGE_SIZE);
    let mut scanned = 0u64;
    while scanned < SCAN_CAP_PAGES {
        let mut i = 0u64;
        while i < count {
            let page = (base / PAGE_SIZE).checked_add(i)?;
            if env.backend.mem.is_mapped(PageNo(page)) {
                break;
            }
            i += 1;
        }
        if i == count {
            return Some(base);
        }
        base = base.checked_add((i + 1) * PAGE_SIZE)?;
        scanned += i + 1;
    }
    None
}
pub fn sys_brk(heap_end: &mut u64, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // ブレークは要求値ではなくページ整列した末尾で記録・返却する。
    // Gap: GAP-0034
    use polyisa_mem::{PAGE_SIZE, Perms, VirtAddr};
    let addr = get64(env, cx.r_a);
    // 未初期化の非常口：像末尾を知らないため要求値を切り上げて使う。
    // run_image 経由では init_brk 済みのため通常は通らない。
    if *heap_end == 0 {
        (*heap_end) = addr.next_multiple_of(PAGE_SIZE);
        set64(env, Gpr(0), *heap_end);
        return Some(TrapOutcome::Handled);
    }
    if addr == 0 {
        // brk(0) は問い合わせであり現ブレークを返す。
        set64(env, Gpr(0), *heap_end);
        return Some(TrapOutcome::Handled);
    }
    let aligned = addr.next_multiple_of(PAGE_SIZE);
    if aligned > *heap_end {
        // 拡張しすぎは失敗扱い（現ブレークを返す）。
        const MAX_GROW: u64 = 256 * 1024 * 1024;
        if aligned - *heap_end > MAX_GROW {
            set64(env, Gpr(0), *heap_end);
            return Some(TrapOutcome::Handled);
        }
        // 縮小で残った写像は消さず、欠けたページだけ足す。
        // 実 brk は縮小で内容を捨てないため、再拡張で上書きしない。
        use polyisa_mem::PageNo;
        let mut cur = *heap_end;
        while cur < aligned {
            if !env.backend.mem.is_mapped(PageNo(cur / PAGE_SIZE))
                && env.backend.mem.map(VirtAddr(cur), 1, Perms::RW).is_err()
            {
                set64(env, Gpr(0), *heap_end);
                return Some(TrapOutcome::Handled);
            }
            cur += PAGE_SIZE;
        }
        (*heap_end) = aligned;
    } else {
        // 縮小は受け付ける（写像は残す）。
        (*heap_end) = aligned;
    }
    set64(env, Gpr(0), *heap_end);
    Some(TrapOutcome::Handled)
}
