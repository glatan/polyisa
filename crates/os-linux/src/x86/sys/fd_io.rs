// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の fd 開閉・パイプ・読み書き系システムコール。
//!
//! open/openat・pipe・read/write/readv/writev・sendfile・pread/pwrite・copy_file_range と fd 表操作を扱う実装である。

use super::signal::raise_sigpipe;
use super::*;
use crate::TrapOutcome;
use crate::x86::{
    EACCES, EAGAIN, EBADF, EFAULT, EINTR, EINVAL, EIO, EISDIR, ENOENT, EPERM, EPIPE, ESPIPE,
    SysCtx, data_access, get64, guest_c_string, guest_exe_redirect, set64,
};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;

impl Linux {
    /// fd の対象。標準 fd の付け替え先も見る。
    pub(super) fn fd_target(&self, fd: u32) -> Option<TargetRef<'_>> {
        if fd < 3 {
            self.std_targets[fd as usize].as_ref().map(TargetRef::Std)
        } else {
            std::cell::Ref::filter_map(self.fds.borrow(), |t| t.target(fd))
                .ok()
                .map(TargetRef::Table)
        }
    }

    /// fd に対応する開ファイルの参照。対象がホストファイルのときだけ。
    pub(super) fn file_ref(&self, fd: u32) -> Option<FileRef<'_>> {
        match self.fd_target(fd)? {
            TargetRef::Table(r) => match &*r {
                polyisa_kernel::FdTarget::File(_) => {
                    Some(FileRef::Table(std::cell::Ref::map(r, |t| match t {
                        polyisa_kernel::FdTarget::File(f) => f,
                        _ => unreachable!(),
                    })))
                }
                _ => None,
            },
            TargetRef::Std(r) => match r {
                polyisa_kernel::FdTarget::File(f) => Some(FileRef::Std(f)),
                _ => None,
            },
        }
    }

    /// fd に対応する開ファイルの可変参照。対象がホストファイルのときだけ。
    pub(super) fn file_mut(&mut self, fd: u32) -> Option<FileMut<'_>> {
        if fd < 3 {
            match self.std_targets[fd as usize].as_mut() {
                Some(polyisa_kernel::FdTarget::File(f)) => Some(FileMut::Std(f)),
                _ => None,
            }
        } else {
            let fm = std::cell::RefMut::filter_map(self.fds.borrow_mut(), |t| t.file_mut(fd));
            fm.ok().map(FileMut::Table)
        }
    }

    /// 真の標準入出力に繋がっているか（閉じても付け替えてもいない）。
    pub(super) fn std_attached(&self, fd: u32) -> bool {
        fd < 3 && !self.std_closed[fd as usize] && self.std_targets[fd as usize].is_none()
    }

    /// fcntl・dup2 の妥当性。接続中・付け替え中の標準 fd と opened fd が真。
    pub(super) fn fd_valid(&self, fd: u32) -> bool {
        self.fd_target(fd).is_some() || (fd < 3 && !self.std_closed[fd as usize])
    }

    /// パイプ端なら (id, read)。
    pub(super) fn pipe_end(&self, fd: u32) -> Option<(u64, bool)> {
        match self.fd_target(fd).as_deref() {
            Some(polyisa_kernel::FdTarget::PipeEnd { id, read }) => Some((*id, *read)),
            _ => None,
        }
    }

    /// 対象を複製する（dup・fork 相当）。パスも返す。
    /// 複製に失敗した対象は None。
    pub(super) fn dup_open(&self, fd: u32) -> Option<(polyisa_kernel::FdTarget, Option<String>)> {
        let target = self.fd_target(fd)?;
        let dup = self.fds.borrow().dup_of(&target)?;
        let path = self.path_of(fd);
        Some((dup, path))
    }

    /// fd の対象を外して閉じる。パイプ端なら待ちを解除する。
    /// 対象がなければ偽。
    pub(super) fn remove_fd(&mut self, fd: u32) -> bool {
        let target = if fd < 3 {
            self.std_targets[fd as usize].take()
        } else {
            self.fds.borrow_mut().take(fd).map(|ent| ent.target)
        };
        let Some(target) = target else {
            return false;
        };
        // POSIX の close 意味論: ファイルを閉じると、そのファイルに対して
        // このプロセスが張ったロックは全部外れる（別 fd 由来のものも）。
        if let polyisa_kernel::FdTarget::File(f) = &target {
            let owner = if self.tgid != 0 { self.tgid } else { self.pid };
            // 表が空ならロックは存在し得ない。fstat のホスト syscall を省く。
            if owner != 0
                && !self.flocks.borrow().is_empty()
                && let Ok(st) = polyisa_host::fstat(f)
            {
                self.flocks
                    .borrow_mut()
                    .release_file((st.dev, st.ino), owner);
                // ロックが外れたかもしれないので待ち側を起こす。
                self.queue.0.borrow_mut().meta.unblock_locks();
            }
        }
        let closed_targets = self.fds.borrow_mut().close_target(&target);
        for (id, wake_r, wake_w) in closed_targets {
            if wake_r {
                self.wake_pipe(id, true);
            }
            if wake_w {
                self.wake_pipe(id, false);
            }
        }
        true
    }

    /// 対象を `newfd` へ置く。先に旧対象を閉じる（dup2 規約）。
    /// 閉じた標準 fd への再配置もここで面倒を見る。
    pub(super) fn install_target(&mut self, t: polyisa_kernel::FdTarget, newfd: u32) {
        self.close_fd(newfd);
        if newfd < 3 {
            let i = newfd as usize;
            self.std_targets[i] = Some(t);
            self.std_paths[i] = None;
            self.std_closed[i] = false;
            self.std_is_stdin[i] = false;
            return;
        }
        self.fds.borrow_mut().place(newfd, t);
    }

    /// HostIo の共有器（初使用で起動）。
    pub(super) fn host_io(&self) -> Option<std::rc::Rc<polyisa_kernel::HostIo>> {
        let mut slot = self.host_io.0.borrow_mut();
        if slot.is_none() {
            *slot = polyisa_kernel::HostIo::spawn().map(std::rc::Rc::new);
        }
        slot.clone()
    }

    /// 最下位の空き番号を割り当てる。閉じた標準 fd・空きスロットを再利用する。
    pub(super) fn alloc_fd(&mut self, f: std::fs::File) -> u32 {
        self.alloc_target(polyisa_kernel::FdTarget::File(f))
    }

    /// 任意の対象を最下位の空き番号へ割り当てる。
    pub(super) fn alloc_target(&mut self, t: polyisa_kernel::FdTarget) -> u32 {
        for i in 0..3usize {
            if self.std_targets[i].is_none() && self.std_closed[i] {
                self.std_targets[i] = Some(t);
                self.std_closed[i] = false;
                self.std_is_stdin[i] = false;
                return i as u32;
            }
        }
        self.fds.borrow_mut().alloc(t)
    }

    /// FD_CLOEXEC を立てる/下ろす。標準 fd の付け替え先は記録しない。
    pub(super) fn set_cloexec(&mut self, fd: u32, on: bool) {
        if fd >= 3 {
            let _ = self.fds.borrow_mut().set_cloexec(fd, on);
        }
    }

    /// ゲスト fd に、openat が開いたホストパスを覚える。
    pub(super) fn remember_path(&mut self, fd: u32, path: String) {
        if fd < 3 {
            self.std_paths[fd as usize] = Some(path);
            return;
        }
        self.fds.borrow_mut().remember_path(fd, path);
    }

    /// ゲスト fd に覚えたホストパス。共有表の参照を返せないので複製で返す。
    pub(super) fn path_of(&self, fd: u32) -> Option<String> {
        if fd < 3 {
            self.std_paths[fd as usize].clone()
        } else {
            self.fds.borrow().path_of(fd).map(str::to_string)
        }
    }

    /// ゲスト fd のパスと、getdents64 の読み終わり印を捨てる。
    pub(super) fn forget_path(&mut self, fd: u32) {
        if fd < 3 {
            self.std_paths[fd as usize] = None;
        } else {
            self.fds.borrow_mut().forget_path(fd);
        }
        self.dir_done.retain(|d| *d != fd);
        self.dir_pos.retain(|(id, _)| *id != fd);
    }

    /// 真の stdin から `dst` へ読む。供給が尽きたら 0。
    pub(super) fn take_stdin(&mut self, dst: &mut [u8]) -> usize {
        let start = self.stdin_pos.min(self.stdin_buf.len());
        let n = (self.stdin_buf.len() - start).min(dst.len());
        dst[..n].copy_from_slice(&self.stdin_buf[start..start + n]);
        self.stdin_pos = start + n;
        n
    }

    /// fd 1 へ書く。capture_out があるときはそこへ溜める。
    pub(super) fn write_fd1(&mut self, bytes: &[u8]) -> usize {
        if self.stdout_is_stderr {
            return std::io::Write::write(&mut std::io::stderr(), bytes).unwrap_or(0);
        }
        if let Some(buf) = self.capture_out.as_ref() {
            buf.borrow_mut().extend_from_slice(bytes);
            return bytes.len();
        }
        std::io::Write::write(&mut std::io::stdout(), bytes).unwrap_or(0)
    }

    /// 標準 fd 1/2 への write。dup2 による付け替えを反映する。
    pub(super) fn write_stdio(&mut self, fd: u32, bytes: &[u8]) -> usize {
        match fd {
            1 => self.write_fd1(bytes),
            2 if self.stderr_is_stdout => self.write_fd1(bytes),
            _ => std::io::Write::write(&mut std::io::stderr(), bytes).unwrap_or(0),
        }
    }

    /// fd を閉じる。標準 fd の初回 close も成功させる。閉じたら真。
    pub(super) fn close_fd(&mut self, fd: u32) -> bool {
        if fd < 3 {
            let i = fd as usize;
            if self.remove_fd(fd) {
                self.std_closed[i] = true;
                self.std_is_stdin[i] = false;
                self.forget_path(fd);
                true
            } else if !self.std_closed[i] {
                self.std_closed[i] = true;
                self.std_is_stdin[i] = false;
                true
            } else {
                false
            }
        } else {
            if self.remove_fd(fd) {
                self.forget_path(fd);
                return true;
            }
            false
        }
    }
}

/// 1 回の read/write でホストに確保する上限（バイト）。ゲスト指定の
/// 長さが大きくても、この刻みで分割して転送する。
pub(super) const IO_CHUNK: usize = 65536;

pub(super) fn sys_open(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // open は dirfd を持たない。パスは AT_FDCWD からの相対パスとして開く。
    let path_addr = get64(env, cx.r_a);
    let flags = get64(env, cx.r_b) as u32;
    let mode = get64(env, cx.r_c) as u32;
    open_at_cwd(sys, env, cx, path_addr, flags, mode)
}

pub(super) fn sys_openat(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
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
pub(super) fn open_synth_netdev(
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

pub(super) fn open_synth_bytes(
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

pub(super) fn open_synth_meminfo(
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

pub(super) fn open_synth_stat(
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

pub(super) fn open_synth_uptime(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    open_synth_bytes(sys, env, cx, "uptime", b"1000.00 1000.00\n")
}

pub(super) fn open_synth_diskstats(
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

pub(super) fn open_at_cwd(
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
pub(super) fn openat_done(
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

pub(super) fn open_at_cwd_run(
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
pub(super) fn open_resolved_path(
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

pub(super) fn pipe_read(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    end: (u64, bool),
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    if !end.1 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if left == 0 {
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let max = usize::try_from(left.min(4096)).unwrap_or(0);
    let got = sys.fds.borrow_mut().pipes().borrow_mut().read(end.0, max);
    match got {
        polyisa_kernel::PipeRead::Bytes(bytes) => {
            if env.backend.mem.write(VirtAddr(buf), &bytes).is_err() {
                return Some(TrapOutcome::Unimplemented);
            }
            sys.wake_pipe(end.0, false);
            set64(env, Gpr(0), bytes.len() as u64);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::PipeRead::Eof => {
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::PipeRead::Empty => {
            if sys.fds.borrow_mut().pipes().borrow().nonblock(end.0, true) {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = None;
            let id = sys.ensure_self();
            sys.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(id.0));
            if sys.interrupt_blocked_syscall(env, cx.neg(EINTR), true) {
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = Some((end.0, true));
            sys.queue.0.borrow_mut().meta.block(
                polyisa_kernel::ThreadId(id.0),
                polyisa_kernel::ThreadWait::Pipe {
                    id: end.0,
                    read: true,
                },
            );
            Some(TrapOutcome::Blocked)
        }
    }
}

pub(super) fn pipe_write(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    end: (u64, bool),
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    if end.1 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if left == 0 {
        set64(env, Gpr(0), 0);
        return Some(TrapOutcome::Handled);
    }
    let take = usize::try_from(left.min(4096)).unwrap_or(0);
    let mut chunk = vec![0u8; take];
    if env
        .backend
        .mem
        .read(VirtAddr(buf), &mut chunk, data_access())
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    let wrote = sys
        .fds
        .borrow_mut()
        .pipes()
        .borrow_mut()
        .write(end.0, &chunk);
    match wrote {
        polyisa_kernel::PipeWrite::Broken => {
            if let Some(out) = raise_sigpipe(sys) {
                return Some(out);
            }
            set64(env, Gpr(0), cx.neg(EPIPE));
            Some(TrapOutcome::Handled)
        }
        polyisa_kernel::PipeWrite::Full => {
            if sys.fds.borrow_mut().pipes().borrow().nonblock(end.0, false) {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = None;
            let id = sys.ensure_self();
            sys.queue
                .0
                .borrow_mut()
                .meta
                .unblock(polyisa_kernel::ThreadId(id.0));
            if sys.interrupt_blocked_syscall(env, cx.neg(EINTR), true) {
                return Some(TrapOutcome::Handled);
            }
            sys.pipe_wait = Some((end.0, false));
            sys.queue.0.borrow_mut().meta.block(
                polyisa_kernel::ThreadId(id.0),
                polyisa_kernel::ThreadWait::Pipe {
                    id: end.0,
                    read: false,
                },
            );
            Some(TrapOutcome::Blocked)
        }
        polyisa_kernel::PipeWrite::Wrote(n) => {
            sys.wake_pipe(end.0, true);
            set64(env, Gpr(0), n as u64);
            Some(TrapOutcome::Handled)
        }
    }
}

pub(super) fn sys_pipe(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // pipe(pipefd)。pipe2 の flags=0 と同じ。zcat が使う。
    open_pipe(sys, env, cx, 0)
}

pub(super) fn sys_pipe2(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let flags = get64(env, cx.r_b);
    open_pipe(sys, env, cx, flags)
}

pub(super) fn open_pipe(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    flags: u64,
) -> Option<TrapOutcome> {
    let addr = get64(env, cx.r_a);
    const O_NONBLOCK: u64 = 0o4000;
    const O_CLOEXEC: u64 = 0o2000000;
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let (rd, wr) = sys.fds.borrow_mut().pipe_pair();
    let read_fd = sys.alloc_target(rd);
    let write_fd = sys.alloc_target(wr);
    if flags & O_NONBLOCK != 0 {
        let _ = sys.fds.borrow_mut().set_nonblock(read_fd, true);
        let _ = sys.fds.borrow_mut().set_nonblock(write_fd, true);
    }
    if flags & O_CLOEXEC != 0 {
        sys.set_cloexec(read_fd, true);
        sys.set_cloexec(write_fd, true);
    }
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&read_fd.to_le_bytes());
    bytes[4..].copy_from_slice(&write_fd.to_le_bytes());
    if env.backend.mem.write(VirtAddr(addr), &bytes).is_err() {
        sys.close_fd(read_fd);
        sys.close_fd(write_fd);
        set64(env, Gpr(0), cx.neg(EFAULT));
        return Some(TrapOutcome::Handled);
    }
    set64(env, Gpr(0), 0);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_read(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let buf = get64(env, cx.r_b);
    let mut left = get64(env, cx.r_c);
    if let Some(end) = sys.pipe_end(fd) {
        return pipe_read(sys, env, cx, end, buf, left);
    }
    // 付け替えた標準 fd はファイルから読む。真の stdin は供給バッファから読む。
    // dup2(0,n) で stdin を指す fd も同様。
    let stdin_empty =
        (fd == 0 || (fd < 3 && sys.std_is_stdin[fd as usize])) && sys.std_attached(fd);
    if stdin_empty {
        // 制御端末の読み取り。background プロセスグループからの読みは
        // SIGTTIN(21) を起こす。配送は syscall 境界の後なので、ここでは
        // 読まずに EINTR を返す近似とする。
        // Ref: SRC-LINUX (7.3) の job control。
        let me = sys.pid;
        let (sid, pgid, fg) = {
            let procs = sys.procs.borrow();
            let id = polyisa_kernel::ProcessId(me);
            (
                procs.sid(id).unwrap_or(me),
                procs.pgid(id).unwrap_or(me),
                procs.tc_getpgrp(procs.sid(id).unwrap_or(me)),
            )
        };
        let _ = sid;
        if pgid != fg {
            sys.shared_pending
                .set(sys.shared_pending.get() | (1u64 << 20));
            set64(env, Gpr(0), cx.neg(EINTR));
            return Some(TrapOutcome::Handled);
        }
    }
    if stdin_empty {
        let mut done = 0u64;
        let mut chunk = vec![0u8; IO_CHUNK];
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            let n = sys.take_stdin(&mut chunk[..take]);
            if n == 0 {
                break;
            }
            if env
                .backend
                .mem
                .write(VirtAddr(buf + done), &chunk[..n])
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            done += n as u64;
            left -= n as u64;
            if n < take {
                break;
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    let Some(mut file) = sys.file_mut(fd) else {
        return fd_read_other(sys, env, cx, fd, buf, left);
    };
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        let n = match std::io::Read::read(&mut *file, &mut chunk[..take]) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                // エラーは EOF ではない。1 バイトも読めていないなら
                // errno を返す(ディレクトリなら EISDIR)。部分読みの
                // 後なら Linux と同じく既読分を返す。
                if done == 0 {
                    set64(
                        env,
                        Gpr(0),
                        cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
                    );
                    return Some(TrapOutcome::Handled);
                }
                break;
            }
        };
        if env
            .backend
            .mem
            .write(VirtAddr(buf + done), &chunk[..n])
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
        done += n as u64;
        left -= n as u64;
        if n < take {
            break;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

/// ファイル・パイプ端・stdin 以外の対象の read。fd 表の対象別
/// 実装へ流し、阻止で読めなければ待ちを張る。
pub(super) fn fd_read_other(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    fd: u32,
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    use polyisa_kernel::FdRead;
    if sys.fds.borrow_mut().target(fd).is_none() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let max = usize::try_from(left.min(IO_CHUNK as u64)).unwrap_or(0);
    // TimerFd は ready が catch_up を進める。
    let _ = sys
        .fds
        .borrow_mut()
        .ready(fd, sys.mono_ns(), sys.sig_pending);
    let fd_read = sys.fds.borrow_mut().read(fd, max);
    match fd_read {
        FdRead::Bytes(bytes) => {
            if env.backend.mem.write(VirtAddr(buf), &bytes).is_err() {
                return Some(TrapOutcome::Unimplemented);
            }
            set64(env, Gpr(0), bytes.len() as u64);
            Some(TrapOutcome::Handled)
        }
        FdRead::Count(v) => {
            if env
                .backend
                .mem
                .write(VirtAddr(buf), &v.to_le_bytes())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            set64(env, Gpr(0), 8);
            Some(TrapOutcome::Handled)
        }
        FdRead::Eof => {
            set64(env, Gpr(0), 0);
            Some(TrapOutcome::Handled)
        }
        FdRead::Empty if sys.fds.borrow_mut().nonblock(fd) => {
            set64(env, Gpr(0), cx.neg(EAGAIN));
            Some(TrapOutcome::Handled)
        }
        FdRead::Empty => {
            let r = crate::wait::read_wait(&sys.fds.borrow(), fd)
                .map(crate::sock::Out::Wait)
                .ok_or(EAGAIN);
            sys.sock_finish(env, r)
        }
        FdRead::IsDir => {
            set64(env, Gpr(0), cx.neg(EISDIR));
            Some(TrapOutcome::Handled)
        }
        FdRead::BadFd => {
            set64(env, Gpr(0), cx.neg(EBADF));
            Some(TrapOutcome::Handled)
        }
        FdRead::Inval => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            Some(TrapOutcome::Handled)
        }
        FdRead::Host(e) => {
            set64(
                env,
                Gpr(0),
                cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
            );
            Some(TrapOutcome::Handled)
        }
    }
}

/// ファイル・パイプ端・stdio 以外の対象の write。eventfd への
/// カウンタ書き込み（8 バイト）も `fd 表` が裁く。
pub(super) fn fd_write_other(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    fd: u32,
    buf: u64,
    left: u64,
) -> Option<TrapOutcome> {
    use polyisa_kernel::FdWrite;
    let is_eventfd = matches!(
        sys.fds.borrow_mut().target(fd),
        Some(polyisa_kernel::FdTarget::EventFd(_))
    );
    if sys.fds.borrow_mut().target(fd).is_none() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let take = usize::try_from(left.min(IO_CHUNK as u64)).unwrap_or(0);
    // eventfd の write は 8 バイトのカウンタ加算（LE 復元）。
    if is_eventfd {
        if take != 8 {
            set64(env, Gpr(0), cx.neg(EINVAL));
            return Some(TrapOutcome::Handled);
        }
        let mut chunk = [0u8; 8];
        if env
            .backend
            .mem
            .read(VirtAddr(buf), &mut chunk, data_access())
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
        let v = u64::from_le_bytes(chunk);
        let ev_written = sys.fds.borrow_mut().write_eventfd(fd, v);
        return match ev_written {
            FdWrite::Done(n) => {
                set64(env, Gpr(0), n as u64);
                Some(TrapOutcome::Handled)
            }
            FdWrite::Full if sys.fds.borrow_mut().nonblock(fd) => {
                set64(env, Gpr(0), cx.neg(EAGAIN));
                Some(TrapOutcome::Handled)
            }
            FdWrite::Full => {
                let r = crate::wait::write_wait(&sys.fds.borrow_mut(), fd)
                    .map(crate::sock::Out::Wait)
                    .ok_or(EAGAIN);
                sys.sock_finish(env, r)
            }
            FdWrite::BadFd => {
                set64(env, Gpr(0), cx.neg(EBADF));
                Some(TrapOutcome::Handled)
            }
            _ => {
                set64(env, Gpr(0), cx.neg(EIO));
                Some(TrapOutcome::Handled)
            }
        };
    }
    let mut chunk = vec![0u8; take];
    if env
        .backend
        .mem
        .read(VirtAddr(buf), &mut chunk, data_access())
        .is_err()
    {
        return Some(TrapOutcome::Unimplemented);
    }
    let fd_written = sys.fds.borrow_mut().write(fd, &chunk);
    match fd_written {
        FdWrite::Done(n) => {
            set64(env, Gpr(0), n as u64);
            Some(TrapOutcome::Handled)
        }
        FdWrite::Pipe => {
            if let Some(out) = raise_sigpipe(sys) {
                return Some(out);
            }
            set64(env, Gpr(0), cx.neg(EPIPE));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Full if sys.fds.borrow_mut().nonblock(fd) => {
            set64(env, Gpr(0), cx.neg(EAGAIN));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Full => {
            let r = crate::wait::write_wait(&sys.fds.borrow_mut(), fd)
                .map(crate::sock::Out::Wait)
                .ok_or(EAGAIN);
            sys.sock_finish(env, r)
        }
        FdWrite::BadFd => {
            set64(env, Gpr(0), cx.neg(EBADF));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Inval => {
            set64(env, Gpr(0), cx.neg(EINVAL));
            Some(TrapOutcome::Handled)
        }
        FdWrite::Host(e) => {
            set64(
                env,
                Gpr(0),
                cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
            );
            Some(TrapOutcome::Handled)
        }
    }
}

pub(super) fn sys_close(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 標準 fd の close も成功させる。uniq は stdin を閉じて開き直す。
    let fd = get64(env, cx.r_a) as u32;
    sys.std_mirror.retain(|(f, _)| *f != fd);
    Some(if sys.close_fd(fd) {
        set64(env, Gpr(0), 0);
        TrapOutcome::Handled
    } else {
        set64(env, Gpr(0), cx.neg(EBADF));
        TrapOutcome::Handled
    })
}

pub(super) fn sys_write(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let buf = get64(env, cx.r_b);
    let mut left = get64(env, cx.r_c);
    if let Some(end) = sys.pipe_end(fd) {
        return pipe_write(sys, env, cx, end, buf, left);
    }
    // dup2(0,n) で stdin を指す fd への write は EBADF（O_RDONLY）。
    if fd < 3 && sys.std_is_stdin[fd as usize] {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let mirror_as = sys
        .std_mirror
        .iter()
        .find(|(f, _)| *f == fd)
        .map(|(_, s)| *s);
    if let Some(orig) = mirror_as {
        let mut done = 0u64;
        let mut chunk = vec![0u8; IO_CHUNK];
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            if env
                .backend
                .mem
                .read(VirtAddr(buf + done), &mut chunk[..take], data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            let n = sys.write_stdio(u32::from(orig), &chunk[..take]);
            done += n as u64;
            left -= n as u64;
            if n < take {
                break;
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    if (fd == 1 || fd == 2) && sys.std_targets[fd as usize].is_none() {
        let mut done = 0u64;
        let mut chunk = vec![0u8; IO_CHUNK];
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            if env
                .backend
                .mem
                .read(VirtAddr(buf + done), &mut chunk[..take], data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            let n = sys.write_stdio(fd, &chunk[..take]);
            done += n as u64;
            left -= n as u64;
            if n < take {
                break;
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    // 開ファイル (opened fd・付け替え先。dup2 で stdout に置いた出力先を含む)
    // への write はホストに書く。読取り専用で開いた場合は EBADF になる。
    let Some(mut file) = sys.file_mut(fd) else {
        return fd_write_other(sys, env, cx, fd, buf, left);
    };
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    let mut err_no: Option<u32> = None;
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        if env
            .backend
            .mem
            .read(VirtAddr(buf + done), &mut chunk[..take], data_access())
            .is_err()
        {
            return Some(TrapOutcome::Unimplemented);
        }
        match std::io::Write::write(&mut *file, &chunk[..take]) {
            Ok(0) => break,
            Ok(n) => {
                done += n as u64;
                left -= n as u64;
                if n < take {
                    break;
                }
            }
            Err(e) => {
                err_no = Some(match e.raw_os_error() {
                    Some(9) => EBADF,
                    Some(13) => EACCES,
                    _ => EINVAL,
                });
                break;
            }
        }
    }
    if done == 0 {
        if let Some(no) = err_no {
            set64(env, Gpr(0), cx.neg(no));
        } else {
            set64(env, Gpr(0), 0);
        }
    } else {
        set64(env, Gpr(0), done);
    }
    Some(TrapOutcome::Handled)
}

pub(super) fn writev_opened(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
    fd: u32,
    iov: u64,
    iovcnt: u64,
) -> Option<TrapOutcome> {
    // 開いたファイルへの writev。dos2unix は一時ファイルへ stdio の writev で書く。
    const IOV_MAX: u64 = 1024;
    if sys.file_ref(fd).is_none() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if iovcnt > IOV_MAX {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    for idx in 0..iovcnt {
        let (base, len) = if cx.is64 && !cx.x32 {
            let mut ent = [0u8; 16];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 16), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from_le_bytes(ent[..8].try_into().unwrap()),
                u64::from_le_bytes(ent[8..].try_into().unwrap()),
            )
        } else {
            let mut ent = [0u8; 8];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 8), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from(u32::from_le_bytes(ent[..4].try_into().unwrap())),
                u64::from(u32::from_le_bytes(ent[4..].try_into().unwrap())),
            )
        };
        let mut left = len;
        let mut off = 0u64;
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            if env
                .backend
                .mem
                .read(VirtAddr(base + off), &mut chunk[..take], data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            let mut file = sys.file_mut(fd).expect("opened fd");
            match std::io::Write::write(&mut *file, &chunk[..take]) {
                Ok(0) => {
                    set64(env, Gpr(0), done);
                    return Some(TrapOutcome::Handled);
                }
                Ok(n) => {
                    done += n as u64;
                    left -= n as u64;
                    off += n as u64;
                    if n < take {
                        set64(env, Gpr(0), done);
                        return Some(TrapOutcome::Handled);
                    }
                }
                Err(e) => {
                    if done == 0 {
                        let no = match e.raw_os_error() {
                            Some(9) => EBADF,
                            Some(13) => EACCES,
                            _ => EINVAL,
                        };
                        set64(env, Gpr(0), cx.neg(no));
                    } else {
                        set64(env, Gpr(0), done);
                    }
                    return Some(TrapOutcome::Handled);
                }
            }
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_writev(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // writev/readv (x86-64: 20/19, x86-32: 146/145)。iovec 配列を辿って転送する。
    // fd 1/2 は標準出力へ、開いたファイルはホストのファイルへ書く。
    let fd = get64(env, cx.r_a) as u32;
    let iov = get64(env, cx.r_b);
    let iovcnt = get64(env, cx.r_c);
    // dup2(0,n) で stdin を指す fd への writev は EBADF（O_RDONLY）。
    if fd < 3 && sys.std_is_stdin[fd as usize] {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    // 付け替えた標準 fd への writev は開ファイルへ書く（sys_write と同じ）。
    // 読取り専用で開いた場合は writev_opened が EBADF を返す。
    if (fd == 1 || fd == 2) && sys.std_targets[fd as usize].is_some() {
        return writev_opened(sys, env, cx, fd, iov, iovcnt);
    }
    if fd != 1 && fd != 2 {
        return writev_opened(sys, env, cx, fd, iov, iovcnt);
    }
    const IOV_MAX: u64 = 1024;
    if iovcnt > IOV_MAX {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    for idx in 0..iovcnt {
        let (base, len) = if cx.is64 && !cx.x32 {
            let mut ent = [0u8; 16];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 16), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from_le_bytes(ent[..8].try_into().unwrap()),
                u64::from_le_bytes(ent[8..].try_into().unwrap()),
            )
        } else {
            let mut ent = [0u8; 8];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 8), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from(u32::from_le_bytes(ent[..4].try_into().unwrap())),
                u64::from(u32::from_le_bytes(ent[4..].try_into().unwrap())),
            )
        };
        let mut left = len;
        let mut off = 0u64;
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            if env
                .backend
                .mem
                .read(VirtAddr(base + off), &mut chunk[..take], data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            let n = sys.write_stdio(fd, &chunk[..take]);
            done += n as u64;
            left -= n as u64;
            off += n as u64;
            if n < take {
                break;
            }
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_readv(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let iov = get64(env, cx.r_b);
    let iovcnt = get64(env, cx.r_c);
    const IOV_MAX: u64 = 1024;
    if iovcnt > IOV_MAX {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    // 付け替えた標準 fd はファイルから読む。真の stdin は空読みのまま。
    // dup2(0,n) で stdin を指す fd も同様。
    let empty_stdin =
        (fd == 0 || (fd < 3 && sys.std_is_stdin[fd as usize])) && sys.std_attached(fd);
    if !empty_stdin && sys.file_ref(fd).is_none() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    for idx in 0..iovcnt {
        let (base, len) = if cx.is64 && !cx.x32 {
            let mut ent = [0u8; 16];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 16), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from_le_bytes(ent[..8].try_into().unwrap()),
                u64::from_le_bytes(ent[8..].try_into().unwrap()),
            )
        } else {
            let mut ent = [0u8; 8];
            if env
                .backend
                .mem
                .read(VirtAddr(iov + idx * 8), &mut ent, data_access())
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            (
                u64::from(u32::from_le_bytes(ent[..4].try_into().unwrap())),
                u64::from(u32::from_le_bytes(ent[4..].try_into().unwrap())),
            )
        };
        let mut left = len;
        let mut off = 0u64;
        while left > 0 {
            let take = left.min(IO_CHUNK as u64) as usize;
            let n = if empty_stdin {
                sys.take_stdin(&mut chunk[..take])
            } else {
                let mut f = sys.file_mut(fd).unwrap();
                match std::io::Read::read(&mut *f, &mut chunk[..take]) {
                    Ok(0) => 0,
                    Ok(n) => n,
                    Err(_) => 0,
                }
            };
            if n == 0 {
                break;
            }
            if env
                .backend
                .mem
                .write(VirtAddr(base + off), &chunk[..n])
                .is_err()
            {
                return Some(TrapOutcome::Unimplemented);
            }
            done += n as u64;
            left -= n as u64;
            off += n as u64;
            if n < take {
                break;
            }
        }
        // 真の stdin は空読みとして次へ進む。
        if empty_stdin {
            continue;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_sendfile(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // sendfile(out_fd, in_fd, offset, count)。offset==NULL のみ受け付ける。
    // in_fd から読んで out_fd (1/2) へ書き、転送バイト数を返す。
    // Ref: SRC-LINUX (7.3).
    let out_fd = get64(env, cx.r_a) as u32;
    let in_fd = get64(env, cx.r_b) as u32;
    let offset = get64(env, cx.r_c);
    let mut left = get64(env, cx.r_d);
    if offset != 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if out_fd != 1 && out_fd != 2 {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    // 付け替えた標準出力は読取り専用のため EBADF。
    if sys.file_ref(out_fd).is_some() {
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    if let Some(end) = sys.pipe_end(in_fd) {
        if !end.1 {
            set64(env, Gpr(0), cx.neg(EBADF));
            return Some(TrapOutcome::Handled);
        }
        let mut done = 0u64;
        while left > 0 {
            let max = usize::try_from(left.min(4096)).unwrap_or(0);
            let got = sys.fds.borrow_mut().pipes().borrow_mut().read(end.0, max);
            match got {
                polyisa_kernel::PipeRead::Bytes(bytes) => {
                    let n = bytes.len();
                    sys.wake_pipe(end.0, false);
                    let w = match out_fd {
                        1 => sys.write_fd1(&bytes),
                        _ => std::io::Write::write(&mut std::io::stderr(), &bytes).unwrap_or(0),
                    };
                    done += n as u64;
                    left -= n as u64;
                    if w < n {
                        break;
                    }
                }
                polyisa_kernel::PipeRead::Eof => break,
                polyisa_kernel::PipeRead::Empty => {
                    if done > 0 {
                        break;
                    }
                    let id = sys.ensure_self();
                    sys.pipe_wait = Some((end.0, true));
                    sys.queue.0.borrow_mut().meta.block(
                        polyisa_kernel::ThreadId(id.0),
                        polyisa_kernel::ThreadWait::Pipe {
                            id: end.0,
                            read: true,
                        },
                    );
                    return Some(TrapOutcome::Blocked);
                }
            }
        }
        set64(env, Gpr(0), done);
        return Some(TrapOutcome::Handled);
    }
    // 付け替えた stdin はファイルから読む。真の stdin は供給バッファから読む。
    let in_empty = in_fd == 0 && sys.std_attached(0);
    if sys.file_ref(in_fd).is_none() {
        if in_empty {
            let mut done = 0u64;
            let mut chunk = vec![0u8; IO_CHUNK];
            while left > 0 {
                let take = left.min(IO_CHUNK as u64) as usize;
                let n = sys.take_stdin(&mut chunk[..take]);
                if n == 0 {
                    break;
                }
                let w = match out_fd {
                    1 => sys.write_fd1(&chunk[..n]),
                    _ => std::io::Write::write(&mut std::io::stderr(), &chunk[..n]).unwrap_or(0),
                };
                done += n as u64;
                left -= n as u64;
                if n < take || w < n {
                    break;
                }
            }
            set64(env, Gpr(0), done);
            return Some(TrapOutcome::Handled);
        }
        set64(env, Gpr(0), cx.neg(EBADF));
        return Some(TrapOutcome::Handled);
    }
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        let n = {
            let Some(mut file) = sys.file_mut(in_fd) else {
                break;
            };
            match std::io::Read::read(&mut *file, &mut chunk[..take]) {
                Ok(n) => n,
                Err(_) => break,
            }
        };
        if n == 0 {
            break;
        }
        let w = match out_fd {
            1 => sys.write_fd1(&chunk[..n]),
            _ => std::io::Write::write(&mut std::io::stderr(), &chunk[..n]).unwrap_or(0),
        };
        done += n as u64;
        left -= n as u64;
        if n < take || w < n {
            break;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

/// `pread64`/`pwrite64`。位置指定の読み書きでファイル位置を動かさない。
/// pos が負なら EINVAL、ファイル以外の対象なら ESPIPE。
/// Ref: SRC-LINUX (7.3)。host の pread/pwrite プリミティブへ落とす。
pub(super) fn sys_pread64(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let buf = get64(env, cx.r_b);
    let len = get64(env, cx.r_c);
    let pos = get64(env, cx.r_d);
    if (pos as i64) < 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if sys.pipe_end(fd).is_some() {
        set64(env, Gpr(0), cx.neg(ESPIPE));
        return Some(TrapOutcome::Handled);
    }
    let Some(file) = sys.file_ref(fd) else {
        let err = if sys.fd_valid(fd) { ESPIPE } else { EBADF };
        set64(env, Gpr(0), cx.neg(err));
        return Some(TrapOutcome::Handled);
    };
    let host_file: &std::fs::File = match &file {
        FileRef::Table(r) => r,
        FileRef::Std(f) => f,
    };
    let mut done = 0u64;
    let mut chunk = vec![0u8; IO_CHUNK];
    let mut left = len;
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        let n = match polyisa_host::pread(host_file, &mut chunk[..take], pos + done) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                if done > 0 {
                    break;
                }
                set64(
                    env,
                    Gpr(0),
                    cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
                );
                return Some(TrapOutcome::Handled);
            }
        };
        if env
            .backend
            .mem
            .write(VirtAddr(buf + done), &chunk[..n])
            .is_err()
        {
            if done == 0 {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            break;
        }
        done += n as u64;
        left -= n as u64;
        if n < take {
            break;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_pwrite64(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    let fd = get64(env, cx.r_a) as u32;
    let buf = get64(env, cx.r_b);
    let len = get64(env, cx.r_c);
    let pos = get64(env, cx.r_d);
    if (pos as i64) < 0 {
        set64(env, Gpr(0), cx.neg(EINVAL));
        return Some(TrapOutcome::Handled);
    }
    if sys.pipe_end(fd).is_some() {
        set64(env, Gpr(0), cx.neg(ESPIPE));
        return Some(TrapOutcome::Handled);
    }
    let Some(file) = sys.file_ref(fd) else {
        let err = if sys.fd_valid(fd) { ESPIPE } else { EBADF };
        set64(env, Gpr(0), cx.neg(err));
        return Some(TrapOutcome::Handled);
    };
    let host_file: &std::fs::File = match &file {
        FileRef::Table(r) => r,
        FileRef::Std(f) => f,
    };
    let mut done = 0u64;
    let mut left = len;
    while left > 0 {
        let take = left.min(IO_CHUNK as u64) as usize;
        let mut chunk = vec![0u8; take];
        if env
            .backend
            .mem
            .read(VirtAddr(buf + done), &mut chunk, data_access())
            .is_err()
        {
            if done == 0 {
                set64(env, Gpr(0), cx.neg(EFAULT));
                return Some(TrapOutcome::Handled);
            }
            break;
        }
        let n = match polyisa_host::pwrite(host_file, &chunk, pos + done) {
            Ok(n) => n,
            Err(e) => {
                if done > 0 {
                    break;
                }
                set64(
                    env,
                    Gpr(0),
                    cx.neg(e.raw_os_error().unwrap_or(EIO as i32) as u32),
                );
                return Some(TrapOutcome::Handled);
            }
        };
        done += n as u64;
        left -= n as u64;
        if n < take {
            break;
        }
    }
    set64(env, Gpr(0), done);
    Some(TrapOutcome::Handled)
}

pub(super) fn host_io_errno(e: &std::io::Error) -> u32 {
    e.raw_os_error().unwrap_or(5) as u32
}

/// copy_file_range の本体。位置指定 I/O の代わりに try_clone した
/// 複製ハンドルを seek して写す。協調シングルスレッドなのでコピー
/// の途中で位置が動くことはない。本来は位置を動かさない点が近似。
pub(super) fn copy_range_host(
    fin: &std::fs::File,
    fout: &std::fs::File,
    roff: Option<u64>,
    woff: Option<u64>,
    len: u64,
) -> std::io::Result<(u64, u64, u64)> {
    // オフセット None はファイルの現在位置から読み書きし、位置を進める
    // （Linux の copy_file_range でポインタ NULL の意味論）。Some は
    // 指定位置で行い、ファイル位置は変えない（近似: try_clone が開ファイル
    // 記述を共有するため実際には動くが、返り位置の報告は正しく行う）。
    use std::io::{Read, Seek, SeekFrom, Write};
    let mut fin = fin.try_clone()?;
    let mut fout = fout.try_clone()?;
    if let Some(r) = roff {
        fin.seek(SeekFrom::Start(r))?;
    }
    if let Some(w) = woff {
        fout.seek(SeekFrom::Start(w))?;
    }
    let mut left = len.min(1 << 31);
    let mut buf = vec![0u8; 65536];
    while left > 0 {
        let chunk = (left as usize).min(buf.len());
        let n = fin.read(&mut buf[..chunk])?;
        if n == 0 {
            break;
        }
        fout.write_all(&buf[..n])?;
        left -= n as u64;
    }
    let copied = len.min(1 << 31) - left;
    let rend = fin.stream_position().unwrap_or(0);
    let wend = fout.stream_position().unwrap_or(0);
    Ok((copied, rend, wend))
}

/// copy_file_range(fd_in, off_in, fd_out, off_out, len, flags)。
/// ホストのファイル同士を read_at/write_at で写す。オフセット NULL は
/// ファイル先頭からの連続コピーとみなす近似（fs::copy の用途では
/// 新規に開いた fd 同士なので先頭からで正しい）。
pub(super) fn sys_copy_file_range(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    let fd_in = get64(env, cx.r_a) as u32;
    let off_in = get64(env, cx.r_b);
    let fd_out = get64(env, cx.r_c) as u32;
    let off_out = get64(env, cx.r_d);
    let len = get64(env, cx.r_e);
    let (fin, fout) = {
        let fds = sys.fds.borrow();
        let fin = fds.file(fd_in).map(|f| f.try_clone());
        let fout = fds.file(fd_out).map(|f| f.try_clone());
        match (fin, fout) {
            (Some(Ok(a)), Some(Ok(b))) => (a, b),
            _ => {
                set64(env, Gpr(0), cx.neg(EBADF));
                return Some(TrapOutcome::Handled);
            }
        }
    };
    let read_off = |env: &BareEnv, at: u64| -> Option<u64> {
        if at == 0 {
            return None;
        }
        let mut b = [0u8; 8];
        env.backend
            .mem
            .read(VirtAddr(at), &mut b, data_access())
            .ok()
            .map(|()| u64::from_le_bytes(b))
    };
    // ポインタ NULL はファイル位置を使う（None）。非 NULL は指す値を
    // 使い、終端位置をメモリへ書き戻す。書き戻しをしないと呼び出し側が
    // 同じ範囲を繰り返しコピーして EOF に届かず、ループが終わらない。
    let roff = if off_in == 0 {
        None
    } else {
        read_off(env, off_in)
    };
    let woff = if off_out == 0 {
        None
    } else {
        read_off(env, off_out)
    };
    let (copied, rend, wend) = match copy_range_host(&fin, &fout, roff, woff, len) {
        Ok(r) => r,
        Err(e) => {
            set64(env, Gpr(0), cx.neg(host_io_errno(&e)));
            return Some(TrapOutcome::Handled);
        }
    };
    let write_back = |env: &mut BareEnv, at: u64, val: u64| {
        if at != 0 {
            let _ = env.backend.mem.write(VirtAddr(at), &val.to_le_bytes());
        }
    };
    write_back(env, off_in, rend);
    write_back(env, off_out, wend);
    set64(env, Gpr(0), copied);
    Some(TrapOutcome::Handled)
}

pub(super) fn sys_readlinkat(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let exe = sys.exe_path.clone();
    crate::x86::sys_readlinkat(
        &root,
        &cwd,
        &exe,
        &sys.fds.borrow_mut(),
        &sys.std_paths,
        env,
        cx,
    )
}

pub(super) fn sys_readlink(sys: &mut Linux, env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    // 実体は `os-linux` に置く。WP2 の移管が終わるまでの適合層。
    sys.ensure_cwd();
    let root = sys.guest_root.clone();
    let cwd = sys.cwd.clone();
    let exe = sys.exe_path.clone();
    crate::x86::sys_readlink(
        &root,
        &cwd,
        &exe,
        &sys.fds.borrow_mut(),
        &sys.std_paths,
        env,
        cx,
    )
}
