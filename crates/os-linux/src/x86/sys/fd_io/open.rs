// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の open/openat および疑似 procfs 生成処理である。

use super::super::*;
use crate::TrapOutcome;
use crate::x86::{
    EACCES, EBADF, EFAULT, EINVAL, ENOENT, EPERM, SysCtx, get64, guest_c_string,
    guest_exe_redirect, set64,
};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;

pub(in crate::x86::sys) fn sys_open(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // open は dirfd を持たない。パスは AT_FDCWD からの相対パスとして開く。
    let path_addr = get64(env, cx.r_a);
    let flags = get64(env, cx.r_b) as u32;
    let mode = get64(env, cx.r_c) as u32;
    open_at_cwd(sys, env, cx, path_addr, flags, mode)
}

pub(in crate::x86::sys) fn sys_openat(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // Gap: GAP-0002
    let dirfd = get64(env, cx.r_a);
    let path_addr = get64(env, cx.r_b);
    let flags = get64(env, cx.r_c) as u32;
    let mode = get64(env, cx.r_d) as u32;
    if cx.is_at_fdcwd(dirfd) {
        return open_at_cwd(sys, env, cx, path_addr, flags, mode);
    }
    // dirfd 相対。dirfd の実パスに継いで開く（newfstatat/statx と
    // 同じく jail 解決は dirfd を開いた時点で済んでいる）。絶対
    // パスは dirfd を無視するので従来経路に流す。fts 系の走査
    // （remove_dir_all 等）が使う。
    let path_bytes = crate::x86::guest_c_string(env, path_addr).unwrap_or_default();
    if path_bytes.starts_with('/') {
        return open_at_cwd(sys, env, cx, path_addr, flags, mode);
    }
    if path_bytes.is_empty() {
        set64(env, Gpr(0), cx.neg(ENOENT));
        return Some(TrapOutcome::Handled);
    }
    let resolved = {
        let fds = sys.fds.borrow();
        fds.file(dirfd as u32)
            .and_then(polyisa_host::fd_path)
            .map(|base| format!("{base}/{path_bytes}"))
    };
    let Some(host_path) = resolved else {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    };
    let out = open_resolved_path(sys, env, cx, flags, mode, host_path);
    openat_done(sys, env, flags, out)
}

/// /proc/net/dev の合成。仮想インターフェース表の内容で動的に作る。
/// カウンタは 0 固定（通信はホスト素通しで集計する仕組みがない）。
pub(in crate::x86::sys) fn open_synth_netdev(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    if sys.netifs.borrow().is_none() {
        *sys.netifs.borrow_mut() = Some(vec![NetIf::lo()]);
    }
    let mut out: Vec<u8> = b"Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
".to_vec();
    {
        let b = sys.netifs.borrow();
        for it in b.as_ref().unwrap() {
            let len = it.name.iter().position(|&c| c == 0).unwrap_or(16);
            let name = std::str::from_utf8(&it.name[..len]).unwrap_or("?");
            // Linux のフォーマット: %6s: あと Receive 8 列 Transmit 8 列。
            let line = format!(
                "{name:>6}: {0:7} {1:5} {2:3} {3:3} {4:3} {5:5} {6:10} {7:9} {8:8} {9:7} {10:4} {11:4} {12:4} {13:5} {14:7} {15:10}\n",
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                0u64,
                name = name,
            );
            out.extend_from_slice(line.as_bytes());
        }
    }
    open_synth_bytes(sys, env, cx, "netdev", &out)
}

pub(in crate::x86::sys) fn open_synth_bytes(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    tag: &str,
    body: &[u8],
) -> Option<TrapOutcome> {
    let path =
        std::env::temp_dir().join(format!("polyisa-{tag}-{}-{}", std::process::id(), sys.pid));
    if std::fs::write(&path, body).is_err() {
        set64(env, Gpr(0), cx.neg(EACCES));
        return Some(TrapOutcome::Handled);
    }
    match std::fs::File::open(&path) {
        Ok(f) => {
            let fd = sys.alloc_fd(f);
            sys.remember_path(fd, path.to_string_lossy().into_owned());
            set64(env, Gpr(0), fd as u64);
            Some(TrapOutcome::Handled)
        }
        Err(_) => {
            set64(env, Gpr(0), cx.neg(ENOENT));
            Some(TrapOutcome::Handled)
        }
    }
}

pub(in crate::x86::sys) fn open_synth_meminfo(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // sysinfo の固定値（1 GiB / 512 MiB）に揃えた kB 表記。
    open_synth_bytes(
        sys,
        env,
        cx,
        "meminfo",
        b"\
MemTotal:        1048576 kB
MemFree:          524288 kB
MemAvailable:     524288 kB
Buffers:               0 kB
Cached:                0 kB
SwapCached:            0 kB
SwapTotal:             0 kB
SwapFree:              0 kB
Shmem:                 0 kB
",
    )
}

pub(in crate::x86::sys) fn open_synth_stat(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // iostat 用。CPU 1 個・全カウンタ 0。
    open_synth_bytes(
        sys,
        env,
        cx,
        "stat",
        b"\
cpu  0 0 0 0 0 0 0 0 0 0
cpu0 0 0 0 0 0 0 0 0 0 0
intr 0
ctxt 0
btime 946688400
processes 0
procs_running 1
procs_blocked 0
",
    )
}

pub(in crate::x86::sys) fn open_synth_uptime(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    open_synth_bytes(sys, env, cx, "uptime", b"1000.00 1000.00\n")
}

pub(in crate::x86::sys) fn open_synth_diskstats(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // major minor name ... 全 0。iostat の Device 行を固定する。
    open_synth_bytes(
        sys,
        env,
        cx,
        "diskstats",
        b"   8       0 sda 1 0 8 0 0 0 0 0 0 0 0 0 0 0 0\n",
    )
}

pub(in crate::x86::sys) fn open_at_cwd(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    path_addr: u64,
    flags: u32,
    mode: u32,
) -> Option<TrapOutcome> {
    let out = open_at_cwd_run(sys, env, cx, path_addr, flags, mode);
    openat_done(sys, env, flags, out)
}

/// openat の共通後処理。O_CLOEXEC を割り当てた fd へ反映する。
/// Handled で小さい返り値は新しい fd（エラーは負の errno で
/// 格納域の上限を越える）。
pub(in crate::x86::sys) fn openat_done(
    sys: &mut Linux,
    env: &mut BareEnv,
    flags: u32,
    out: Option<TrapOutcome>,
) -> Option<TrapOutcome> {
    const O_CLOEXEC: u32 = 0o2000000;
    if flags & O_CLOEXEC != 0 && matches!(out, Some(TrapOutcome::Handled)) {
        let ret = get64(env, Gpr(0));
        if ret < 1024 {
            sys.set_cloexec(ret as u32, true);
        }
    }
    out
}

pub(in crate::x86::sys) fn open_at_cwd_run(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    path_addr: u64,
    flags: u32,
    mode: u32,
) -> Option<TrapOutcome> {
    // 書込み・生成・切詰めを受け付ける。O_NONBLOCK/O_DIRECTORY/O_NOFOLLOW 等は無視する。
    // truncate/cp/split が O_WRONLY|O_CREAT 等で開く。Ref: SRC-LINUX (7.3).
    const O_ACCMODE: u32 = 3;
    let acc = flags & O_ACCMODE;
    if acc > 2 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let path = match guest_c_string(env, path_addr) {
        Some(p) => p,
        None => {
            // NULL や読めないパスは Linux と同様 EFAULT。
            set64(env, Gpr(0), cx.neg(EFAULT));
            return Some(TrapOutcome::Handled);
        }
    };
    sys.ensure_cwd();
    let Some(path) = sys.resolve_path(&path) else {
        set64(env, Gpr(0), cx.neg(EPERM));
        return Some(TrapOutcome::Handled);
    };
    // /dev/fd/N ・ /proc/self/fd/N はゲスト fd N の複製を開く。
    // ホストのパスとして開くとエミュレータ自身の記述子を誤って開く。
    // jobserver crate が token 読み取り fd の複製に使う。
    let fd_rest = path
        .strip_prefix("/dev/fd/")
        .or_else(|| path.strip_prefix("/proc/self/fd/"));
    if let Some(rest) = fd_rest
        && let Ok(target_fd) = rest.parse::<u32>()
    {
        if let Some((dup, p)) = sys.dup_open(target_fd) {
            let fd = sys.alloc_target(dup);
            if let Some(p) = p {
                sys.remember_path(fd, p);
            }
            set64(env, Gpr(0), fd as u64);
        } else {
            set64(env, Gpr(0), cx.neg(ENOENT));
        }
        return Some(TrapOutcome::Handled);
    }
    // ホストの /proc を見せると free/iostat の数値が揺らぐ。固定の合成ファイルを開く。
    if path == "/proc/meminfo" {
        return open_synth_meminfo(sys, env, cx);
    }
    if path == "/proc/stat" {
        return open_synth_stat(sys, env, cx);
    }
    if path == "/proc/uptime" {
        return open_synth_uptime(sys, env, cx);
    }
    if path == "/proc/diskstats" {
        return open_synth_diskstats(sys, env, cx);
    }
    if path == "/proc/loadavg" {
        return open_synth_bytes(sys, env, cx, "loadavg", b"0.00 0.00 0.00 1/1 1\n");
    }
    if path == "/proc/modules" {
        // lsmod。モジュール無しの固定表。
        return open_synth_bytes(sys, env, cx, "modules", b"");
    }
    if path == "/proc/sys/kernel/tainted" {
        return open_synth_bytes(sys, env, cx, "tainted", b"0\n");
    }
    if path == "/proc/net/dev" {
        // 仮想インターフェース表から合成する。ioctl の写像と観測を
        // 揃えるため、ホストの /proc/net/dev は素通ししない。
        return open_synth_netdev(sys, env, cx);
    }
    if path == "/proc/net/route" {
        // route。宛先無しの見出しだけを出す入力。
        return open_synth_bytes(
            sys,
            env,
            cx,
            "netroute",
            b"Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n",
        );
    }
    if path == "/proc/net/tcp"
        || path == "/proc/net/tcp6"
        || path == "/proc/net/udp"
        || path == "/proc/net/udp6"
        || path == "/proc/net/raw"
        || path == "/proc/net/raw6"
    {
        // netstat。接続無しの見出し行のみ。
        return open_synth_bytes(
            sys,
            env,
            cx,
            "nettcp",
            b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
        );
    }
    if path == "/proc/net/unix" {
        return open_synth_bytes(
            sys,
            env,
            cx,
            "netunix",
            b"Num       RefCount Protocol Flags    Type St Inode Path\n",
        );
    }
    // lsscsi 用。ホストの SCSI 一覧は見せず、1 台だけ固定する。
    if let Some(rest) = path.strip_prefix("/sys/bus/scsi/devices/0:0:0:0/") {
        let body: &[u8] = match rest {
            "vendor" => b"PolyISA\n",
            "model" => b"Disk\n",
            "rev" => b"1.0\n",
            "type" => b"0\n",
            _ => b"",
        };
        if !body.is_empty() {
            return open_synth_bytes(sys, env, cx, "scsi", body);
        }
    }
    // ps / top / pstree 用。ホストの PID 一覧は見せず、pid 1 だけを固定する。
    if path == "/proc/1/stat"
        || path == "/proc/self/stat"
        || path == "/proc/1/task/1/stat"
        || path == "/proc/self/task/1/stat"
    {
        return open_synth_bytes(
            sys,
            env,
            cx,
            "pidstat",
            b"1 (init) S 0 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        );
    }
    if path == "/proc/1/cmdline" || path == "/proc/self/cmdline" {
        return open_synth_bytes(sys, env, cx, "pidcmd", b"/sbin/init\0");
    }
    if path == "/proc/1/status" || path == "/proc/self/status" {
        return open_synth_bytes(
            sys,
            env,
            cx,
            "pidstatus",
            b"\
Name:\tinit
Uid:\t0\t0\t0\t0
Gid:\t0\t0\t0\t0
PPid:\t0
Threads:\t1
Cpus_allowed:\t1
Cpus_allowed_list:\t0
",
        );
    }
    if path == "/proc/1/comm" || path == "/proc/self/comm" {
        return open_synth_bytes(sys, env, cx, "pidcomm", b"init\n");
    }
    if path == "/proc/1/smaps"
        || path == "/proc/self/smaps"
        || path == "/proc/1/maps"
        || path == "/proc/self/maps"
    {
        // pmap は maps が無いとき見出しだけ出す（ホストの pid 1 も maps を読めない環境がある）。
        set64(env, Gpr(0), cx.neg(ENOENT));
        return Some(TrapOutcome::Handled);
    }
    if path == "/etc/hosts" {
        return open_synth_bytes(
            sys,
            env,
            cx,
            "hosts",
            b"127.0.0.1 localhost.localdomain localhost\n",
        );
    }
    // /proc/self/exe はゲスト実行ファイル自身を開く（ホスト exe ではない）。
    // readlink と同じ合成。書込み付きは Linux と同様に EACCES。
    if let Some(real) = guest_exe_redirect(&sys.exe_path, &path) {
        if acc != 0 || flags & (0o100 | 0o1000 | 0o2000) != 0 {
            set64(env, Gpr(0), cx.neg(EACCES));
            return Some(TrapOutcome::Handled);
        }
        return Some(match std::fs::File::open(&real) {
            Ok(f) => {
                let fd = sys.alloc_fd(f);
                sys.remember_path(fd, path);
                set64(env, Gpr(0), fd as u64);
                TrapOutcome::Handled
            }
            Err(e) => {
                let no = match e.kind() {
                    std::io::ErrorKind::NotFound => ENOENT,
                    std::io::ErrorKind::PermissionDenied => EACCES,
                    _ => EINVAL,
                };
                set64(env, Gpr(0), cx.neg(no));
                TrapOutcome::Handled
            }
        });
    }
    open_resolved_path(sys, env, cx, flags, mode, path)
}

/// 解決済みのホストパスを `flags` の意味で開いて fd を割り当てる。
/// openat の AT_FDCWD・dirfd 相対の両経路が共有する末端。
pub(in crate::x86::sys) fn open_resolved_path(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    flags: u32,
    mode: u32,
    path: String,
) -> Option<TrapOutcome> {
    const O_ACCMODE: u32 = 3;
    const O_CREAT: u32 = 0o100;
    const O_EXCL: u32 = 0o200;
    const O_TRUNC: u32 = 0o1000;
    const O_APPEND: u32 = 0o2000;
    let acc = flags & O_ACCMODE;
    if acc > 2 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let want_write = acc != 0 || flags & (O_CREAT | O_TRUNC | O_APPEND) != 0;
    let opened = if want_write {
        let create_new = flags & (O_CREAT | O_EXCL) == (O_CREAT | O_EXCL);
        let create = flags & O_CREAT != 0 && !create_new;
        let perm = if flags & O_CREAT != 0 {
            (mode & 0o7777) & !sys.umask
        } else {
            0o666
        };
        polyisa_host::open_with_mode(
            &path,
            acc != 1,
            create,
            create_new,
            flags & O_TRUNC != 0,
            flags & O_APPEND != 0,
            perm,
        )
    } else {
        std::fs::File::open(&path)
    };
    Some(match opened {
        Ok(f) => {
            let fd = sys.alloc_fd(f);
            sys.remember_path(fd, path);
            set64(env, Gpr(0), fd as u64);
            TrapOutcome::Handled
        }
        Err(e) => {
            let no = match e.kind() {
                std::io::ErrorKind::NotFound => ENOENT,
                std::io::ErrorKind::PermissionDenied => EACCES,
                std::io::ErrorKind::AlreadyExists => 17,
                _ => EINVAL,
            };
            set64(env, Gpr(0), cx.neg(no));
            TrapOutcome::Handled
        }
    })
}
