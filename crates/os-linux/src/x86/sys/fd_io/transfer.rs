// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の readv/writev・sendfile・pread/pwrite・copy_file_range・readlink 処理である。

use super::super::*;
use super::IO_CHUNK;
use crate::TrapOutcome;
use crate::x86::{EACCES, EBADF, EFAULT, EINVAL, EIO, ESPIPE, SysCtx, data_access, get64, set64};
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;
use polyisa_mem::VirtAddr;

pub(in crate::x86::sys) fn writev_opened(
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

pub(in crate::x86::sys) fn sys_writev(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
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

pub(in crate::x86::sys) fn sys_readv(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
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

pub(in crate::x86::sys) fn sys_sendfile(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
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
pub(in crate::x86::sys) fn sys_pread64(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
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

pub(in crate::x86::sys) fn sys_pwrite64(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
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

pub(in crate::x86::sys) fn host_io_errno(e: &std::io::Error) -> u32 {
    e.raw_os_error().unwrap_or(5) as u32
}

/// copy_file_range の本体。位置指定 I/O の代わりに try_clone した
/// 複製ハンドルを seek して写す。協調シングルスレッドなのでコピー
/// の途中で位置が動くことはない。本来は位置を動かさない点が近似。
pub(in crate::x86::sys) fn copy_range_host(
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
pub(in crate::x86::sys) fn sys_copy_file_range(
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

pub(in crate::x86::sys) fn sys_readlinkat(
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

pub(in crate::x86::sys) fn sys_readlink(
    sys: &mut Linux,
    env: &mut BareEnv,
    cx: &SysCtx,
) -> Option<TrapOutcome> {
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
