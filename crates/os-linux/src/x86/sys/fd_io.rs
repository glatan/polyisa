// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux の fd 開閉・パイプ・読み書き系システムコール。
//!
//! open/openat・pipe・read/write/readv/writev・sendfile・pread/pwrite・copy_file_range と fd 表操作を扱う実装である。

use super::*;

mod open;
mod read_write;
mod transfer;

pub(super) use open::*;
pub(super) use read_write::*;
pub(super) use transfer::*;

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
