// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! `FdTable` に対する入出力（read・write・seek・truncate・nonblock・ready）である。

use std::rc::Rc;

use super::pipe_sock::{PipeRead, PipeWrite};
#[cfg(unix)]
use super::table::sock_ready;
use super::table::{FdTable, reg_events_match, target_ready};
use super::target::{FdRead, FdSeek, FdTarget, FdWrite, Ready};

impl FdTable {
    /// ftruncate。File はホストの `set_len`、MemFd は中身の長さを
    /// 変える（伸びた分は 0）。対象外は偽。
    pub fn truncate(&mut self, fd: u32, len: u64) -> bool {
        match self.target(fd) {
            Some(FdTarget::File(f)) => f.set_len(len).is_ok(),
            Some(FdTarget::MemFd(m)) => {
                let mut m = m.borrow_mut();
                m.data.resize(len as usize, 0);
                if m.pos > len {
                    m.pos = len;
                }
                true
            }
            _ => false,
        }
    }

    /// fd の O_NONBLOCK。対象種別ごとの置き場所を見る。
    /// ホストのファイルには記録しない（通常ファイルでは読み書きに
    /// 影響しないため、旗だけ持っても読み出せない場所がない）。
    #[must_use]
    pub fn nonblock(&self, fd: u32) -> bool {
        match self.target(fd) {
            Some(FdTarget::PipeEnd { id, read }) => self.pipes.borrow().nonblock(*id, *read),
            Some(FdTarget::PairSock { pair, end }) => pair.borrow().is_nonblock(*end),
            Some(FdTarget::NetlinkSock(nl)) => nl.borrow().nonblock,
            #[cfg(unix)]
            Some(FdTarget::HostSock(s)) => s.nonblock.get(),
            Some(FdTarget::EventFd(s)) => s.nonblock.get(),
            Some(FdTarget::TimerFd(s)) => s.borrow().nonblock,
            Some(FdTarget::SignalFd(s)) => s.nonblock.get(),
            Some(FdTarget::MemFd(m)) => m.borrow().nonblock,
            Some(FdTarget::Terminal(n)) => n.get(),
            _ => false,
        }
    }

    /// fd の O_NONBLOCK を変える。対象がなければ偽。
    /// ホストのファイルは成功として扱うが記録しない（上記）。
    pub fn set_nonblock(&mut self, fd: u32, on: bool) -> bool {
        match self.target(fd) {
            Some(FdTarget::PipeEnd { id, read }) => {
                let (id, read) = (*id, *read);
                self.pipes.borrow_mut().set_nonblock(id, read, on)
            }
            Some(FdTarget::PairSock { pair, end }) => {
                pair.borrow_mut().set_nonblock(*end, on);
                true
            }
            Some(FdTarget::NetlinkSock(nl)) => {
                nl.borrow_mut().nonblock = on;
                true
            }
            #[cfg(unix)]
            Some(FdTarget::HostSock(s)) => {
                s.nonblock.set(on);
                true
            }
            Some(FdTarget::EventFd(s)) => {
                s.nonblock.set(on);
                true
            }
            Some(FdTarget::TimerFd(s)) => {
                s.borrow_mut().nonblock = on;
                true
            }
            Some(FdTarget::SignalFd(s)) => {
                s.nonblock.set(on);
                true
            }
            Some(FdTarget::MemFd(m)) => {
                m.borrow_mut().nonblock = on;
                true
            }
            Some(FdTarget::Terminal(n)) => {
                n.set(on);
                true
            }
            Some(FdTarget::File(_)) => true,
            _ => false,
        }
    }

    /// 準備状態を集める。`now` は単調時計の今（ナノ秒。timerfd の
    /// 判定に使う。使わないなら任意の値）、`pending` は ABI の
    /// 保留シグナル集合（signalfd の判定に使う）。
    #[must_use]
    pub fn ready(&self, fd: u32, now: u64, pending: u64) -> Ready {
        match self.target(fd) {
            None => Ready::default(),
            Some(FdTarget::File(_)) | Some(FdTarget::MemFd(_)) => Ready {
                read: true,
                write: true,
                ..Ready::default()
            },
            Some(FdTarget::Terminal(_)) => Ready {
                read: true,
                write: true,
                ..Ready::default()
            },
            Some(FdTarget::PipeEnd { id, read }) => self.pipes.borrow().ready(*id, *read),
            Some(FdTarget::PairSock { pair, end }) => pair.borrow().ready(*end),
            Some(FdTarget::NetlinkSock(nl)) => nl.borrow().ready(),
            #[cfg(unix)]
            Some(FdTarget::HostSock(s)) => sock_ready(s.sock.ready()),
            Some(FdTarget::EventFd(s)) => {
                let count = s.count.get();
                Ready {
                    read: count > 0,
                    write: count < u64::MAX - 1,
                    ..Ready::default()
                }
            }
            Some(FdTarget::TimerFd(s)) => s.borrow_mut().ready(now),
            Some(FdTarget::SignalFd(s)) => Ready {
                read: pending & s.mask.get() != 0,
                ..Ready::default()
            },
            Some(FdTarget::Reserved) => Ready::default(),
            Some(FdTarget::Epoll(set)) => {
                let set = set.borrow();
                let any = set.regs.iter().any(|reg| {
                    let r = target_ready(&reg.target, &self.pipes, now, pending, 0);
                    reg_events_match(reg.events, r)
                });
                Ready {
                    read: any,
                    ..Ready::default()
                }
            }
        }
    }

    /// `read` の対象別実装。`max` は読む上限。
    /// Signalfd は ABI 側の保留照合が要るので `Inval` を返し、
    /// 呼び出し側で扱う。
    pub fn read(&mut self, fd: u32, max: usize) -> FdRead {
        if matches!(self.target(fd), Some(FdTarget::File(_))) {
            return self.read_file(fd, max);
        }
        let Some(target) = self.target(fd) else {
            return FdRead::BadFd;
        };
        match target {
            FdTarget::File(_) => unreachable!(),
            FdTarget::PipeEnd { id, read } => {
                if !*read {
                    return FdRead::BadFd;
                }
                let (id, max) = (*id, max);
                match self.pipes.borrow_mut().read(id, max) {
                    PipeRead::Bytes(b) => FdRead::Bytes(b),
                    PipeRead::Eof => FdRead::Eof,
                    PipeRead::Empty => FdRead::Empty,
                }
            }
            FdTarget::PairSock { pair, end } => {
                let (pair, end) = (Rc::clone(pair), *end);
                match pair.borrow_mut().recv(end, max) {
                    PipeRead::Bytes(b) => FdRead::Bytes(b),
                    PipeRead::Eof => FdRead::Eof,
                    PipeRead::Empty => FdRead::Empty,
                }
            }
            FdTarget::NetlinkSock(nl) => {
                let nl = Rc::clone(nl);
                match nl.borrow_mut().recv() {
                    Some(b) => FdRead::Bytes(b),
                    None => FdRead::Empty,
                }
            }
            #[cfg(unix)]
            FdTarget::HostSock(s) => match s.sock.recv(max.min(65536)) {
                Ok(b) if b.is_empty() => FdRead::Eof,
                Ok(b) => FdRead::Bytes(b),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => FdRead::Empty,
                Err(e) => FdRead::Host(e),
            },
            FdTarget::EventFd(s) => {
                if max < 8 {
                    return FdRead::Inval;
                }
                let count = s.count.get();
                if count == 0 {
                    return FdRead::Empty;
                }
                if s.semaphore {
                    s.count.set(count - 1);
                    FdRead::Count(1)
                } else {
                    s.count.set(0);
                    FdRead::Count(count)
                }
            }
            FdTarget::TimerFd(s) => {
                if max < 8 {
                    return FdRead::Inval;
                }
                // `now` は呼び出し側の時計に依るので read では
                // catch_up を呼び出し側に任せる。ここでは溜まった
                // 回数だけを読む（catch_up 済み前提）。
                let mut st = s.borrow_mut();
                if st.expirations == 0 {
                    FdRead::Empty
                } else {
                    let n = st.expirations;
                    st.expirations = 0;
                    FdRead::Count(n)
                }
            }
            FdTarget::SignalFd(_) | FdTarget::Epoll(_) => FdRead::Inval,
            FdTarget::Reserved => FdRead::BadFd,
            FdTarget::MemFd(m) => {
                let mut m = m.borrow_mut();
                if m.pos as usize >= m.data.len() {
                    return FdRead::Eof;
                }
                let n = max.min(m.data.len() - m.pos as usize);
                let buf = m.data[m.pos as usize..m.pos as usize + n].to_vec();
                m.pos += n as u64;
                FdRead::Bytes(buf)
            }
            FdTarget::Terminal(_) => {
                use std::io::Read as _;
                let mut buf = vec![0u8; max.min(4096)];
                match std::io::stdin().read(&mut buf) {
                    Ok(0) => FdRead::Eof,
                    Ok(n) => {
                        buf.truncate(n);
                        FdRead::Bytes(buf)
                    }
                    Err(e) => FdRead::Host(e),
                }
            }
        }
    }

    /// ホストファイルの read。
    fn read_file(&mut self, fd: u32, max: usize) -> FdRead {
        use std::io::Read as _;
        let Some(file) = self.file_mut(fd) else {
            return FdRead::BadFd;
        };
        if file.metadata().map(|m| m.is_dir()).unwrap_or(false) {
            return FdRead::IsDir;
        }
        let mut buf = vec![0u8; max.min(65536)];
        match file.read(&mut buf) {
            Ok(0) => FdRead::Eof,
            Ok(n) => {
                buf.truncate(n);
                FdRead::Bytes(buf)
            }
            Err(e) => FdRead::Host(e),
        }
    }

    /// `write` の対象別実装。
    pub fn write(&mut self, fd: u32, bytes: &[u8]) -> FdWrite {
        if matches!(self.target(fd), Some(FdTarget::File(_))) {
            return self.write_file(fd, bytes);
        }
        let Some(target) = self.target(fd) else {
            return FdWrite::BadFd;
        };
        match target {
            FdTarget::File(_) => unreachable!(),
            FdTarget::PipeEnd { id, read } => {
                if *read {
                    return FdWrite::BadFd;
                }
                let id = *id;
                match self.pipes.borrow_mut().write(id, bytes) {
                    PipeWrite::Wrote(n) => FdWrite::Done(n),
                    PipeWrite::Full => FdWrite::Full,
                    PipeWrite::Broken => FdWrite::Pipe,
                }
            }
            FdTarget::PairSock { pair, end } => {
                let (pair, end) = (Rc::clone(pair), *end);
                match pair.borrow_mut().send(end, bytes) {
                    Some(n) => FdWrite::Done(n),
                    None => FdWrite::Pipe,
                }
            }
            #[cfg(unix)]
            FdTarget::HostSock(s) => match s.sock.send(bytes) {
                Ok(n) => FdWrite::Done(n),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => FdWrite::Full,
                Err(e) => FdWrite::Host(e),
            },
            FdTarget::NetlinkSock(_) => {
                // 要求の解釈は ABI 側が sendmsg 経路で行う。素の write
                // は受理だけして捨てる。
                FdWrite::Done(bytes.len())
            }
            FdTarget::EventFd(_) => {
                // カウンタの復元はゲストのエンディアンを知る
                // 呼び出し側の仕事。`write_eventfd` を使う。
                FdWrite::Inval
            }
            FdTarget::MemFd(m) => {
                let mut m = m.borrow_mut();
                let pos = m.pos as usize;
                let end = pos.saturating_add(bytes.len());
                if pos > m.data.len() {
                    m.data.resize(pos, 0);
                }
                if end > m.data.len() {
                    m.data.resize(end, 0);
                }
                m.data[pos..end].copy_from_slice(bytes);
                m.pos = end as u64;
                FdWrite::Done(bytes.len())
            }
            FdTarget::TimerFd(_) | FdTarget::SignalFd(_) | FdTarget::Epoll(_) => FdWrite::Inval,
            FdTarget::Reserved => FdWrite::BadFd,
            FdTarget::Terminal(_) => {
                use std::io::Write as _;
                match std::io::stdout().write(bytes) {
                    Ok(n) => FdWrite::Done(n),
                    Err(e) => FdWrite::Host(e),
                }
            }
        }
    }

    /// eventfd への加算。値 `v` は呼び出し側がゲストのエンディアンで
    /// 復元済みのもの。対象が eventfd でなければ `BadFd`。
    pub fn write_eventfd(&mut self, fd: u32, v: u64) -> FdWrite {
        match self.target(fd) {
            Some(FdTarget::EventFd(s)) => {
                let cur = s.count.get();
                // 0xFFFF_FFFF_FFFF_FFFF の書き込み自体は EINVAL。
                // 合計が MAX に達する書き込みは EAGAIN/待ち。
                if v == u64::MAX {
                    return FdWrite::Inval;
                }
                if cur.saturating_add(v) == u64::MAX {
                    return FdWrite::Full;
                }
                s.count.set(cur + v);
                FdWrite::Done(8)
            }
            Some(_) => FdWrite::BadFd,
            None => FdWrite::BadFd,
        }
    }

    /// ホストファイルの write。
    fn write_file(&mut self, fd: u32, bytes: &[u8]) -> FdWrite {
        use std::io::Write as _;
        let Some(file) = self.file_mut(fd) else {
            return FdWrite::BadFd;
        };
        match file.write(bytes) {
            Ok(n) => FdWrite::Done(n),
            Err(e) => FdWrite::Host(e),
        }
    }

    /// `lseek` の対象別実装。whence は 0=SET/1=CUR/2=END。
    pub fn seek(&mut self, fd: u32, off: i64, whence: u32) -> FdSeek {
        use std::io::{Seek as _, SeekFrom};
        if matches!(self.target(fd), Some(FdTarget::File(_))) {
            let from = match whence {
                0 => SeekFrom::Start(off as u64),
                1 => SeekFrom::Current(off),
                2 => SeekFrom::End(off),
                _ => return FdSeek::Inval,
            };
            let Some(file) = self.file_mut(fd) else {
                return FdSeek::Pipe;
            };
            return match file.seek(from) {
                Ok(p) => FdSeek::Pos(p),
                Err(e) => FdSeek::Host(e),
            };
        }
        match self.target(fd) {
            Some(FdTarget::MemFd(m)) => {
                let mut m = m.borrow_mut();
                let base: i128 = match whence {
                    0 => 0,
                    1 => m.pos as i128,
                    2 => m.data.len() as i128,
                    _ => return FdSeek::Inval,
                };
                let pos = base + off as i128;
                if pos < 0 {
                    return FdSeek::Inval;
                }
                m.pos = pos as u64;
                FdSeek::Pos(m.pos)
            }
            Some(_) => FdSeek::Pipe,
            None => FdSeek::Pipe,
        }
    }
}
