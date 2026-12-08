// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! パイプ・ソケット対・netlink ソケットのカーネル内実装である。

use std::collections::VecDeque;

use super::target::Ready;

/// ゲストプロセス間で共有するパイプのバッファ。
#[derive(Debug, Default)]
pub struct PipeTable {
    next: u64,
    pipes: Vec<Pipe>,
}

#[derive(Debug)]
struct Pipe {
    id: u64,
    data: VecDeque<u8>,
    readers: u32,
    writers: u32,
    /// 読み端・書き端の記述子が持つ O_NONBLOCK。dup で複製した端は
    /// 同じ記述を指すので旗はパイプ側に置く。
    rd_nonblock: bool,
    wr_nonblock: bool,
}

/// Linux 既定のパイプ容量。現行の syscall 層は一度に 4096 バイトまで
/// 書くため、各 write は PIPE_BUF 以下の atomic write として扱える。
pub const PIPE_CAPACITY: usize = 65536;

/// パイプからの読み出し。
#[derive(Debug, PartialEq, Eq)]
pub enum PipeRead {
    /// 取り出したバイト列。
    Bytes(Vec<u8>),
    /// 書き手がなく、バッファも空。
    Eof,
    /// 書き手が残っていて、バッファが空。
    Empty,
}

/// パイプへの書き込み結果。
#[derive(Debug, PartialEq, Eq)]
pub enum PipeWrite {
    /// 書き込んだバイト数。
    Wrote(usize),
    /// 容量不足。PIPE_BUF 以下の write なので部分書込みはしない。
    Full,
    /// 読み手がいない。
    Broken,
}

impl PipeTable {
    /// 読み端と書き端を一つずつ持つパイプを作る。
    pub fn open(&mut self) -> u64 {
        self.next += 1;
        let id = self.next;
        self.pipes.push(Pipe {
            id,
            data: VecDeque::new(),
            readers: 1,
            writers: 1,
            rd_nonblock: false,
            wr_nonblock: false,
        });
        id
    }

    /// fork で端を複製したときに数を増やす。
    pub fn dup(&mut self, id: u64, read: bool) {
        if let Some(pipe) = self.get_mut(id) {
            if read {
                pipe.readers += 1;
                if std::env::var_os("POLYISA_PIPE_DEBUG").is_some() {
                    eprintln!(
                        "pipe {id} dup readers={} writers={}",
                        pipe.readers, pipe.writers
                    );
                }
            } else {
                pipe.writers += 1;
                if std::env::var_os("POLYISA_PIPE_DEBUG").is_some() {
                    eprintln!(
                        "pipe {id} dup-write readers={} writers={}",
                        pipe.readers, pipe.writers
                    );
                }
            }
        }
    }

    /// 端を閉じる。返り値は（閉じた端が書き端で読み手が残る=読み側の
    /// 待ちを解除する目、閉じた端が読み端で書き手が残る=書き側を
    /// エラーにする目）の（id, 読み解除, 書き解除）。
    pub fn close(&mut self, id: u64, read: bool) -> (bool, bool) {
        let Some(pipe) = self.get_mut(id) else {
            return (false, false);
        };
        if read {
            pipe.readers = pipe.readers.saturating_sub(1);
            if std::env::var_os("POLYISA_PIPE_DEBUG").is_some() {
                eprintln!(
                    "pipe {id} close-read readers={} writers={}",
                    pipe.readers, pipe.writers
                );
            }
            (false, pipe.readers == 0 && pipe.writers > 0)
        } else {
            pipe.writers = pipe.writers.saturating_sub(1);
            if std::env::var_os("POLYISA_PIPE_DEBUG").is_some() {
                eprintln!(
                    "pipe {id} close-write readers={} writers={}",
                    pipe.readers, pipe.writers
                );
            }
            (pipe.writers == 0 && pipe.readers > 0, false)
        }
    }

    /// 最大 `max` バイト読む。
    pub fn read(&mut self, id: u64, max: usize) -> PipeRead {
        let dbg = std::env::var_os("POLYISA_PIPE_DEBUG").is_some();
        let Some(pipe) = self.get_mut(id) else {
            if dbg {
                eprintln!("pipe {id} read EOF(no-entry)");
            }
            return PipeRead::Eof;
        };
        if pipe.data.is_empty() {
            if pipe.writers == 0 {
                if dbg {
                    eprintln!("pipe {id} read EOF(writers=0) readers={}", pipe.readers);
                }
                PipeRead::Eof
            } else {
                PipeRead::Empty
            }
        } else {
            let n = max.min(pipe.data.len());
            PipeRead::Bytes(pipe.data.drain(..n).collect())
        }
    }

    /// パイプへ書く。読み手喪失は `Broken`、容量不足は `Full`。
    /// 一度の write は PIPE_BUF 以下なので、容量が足りなければ何も
    /// 書かず atomic 性を保つ。
    pub fn write(&mut self, id: u64, bytes: &[u8]) -> PipeWrite {
        let Some(pipe) = self.get_mut(id) else {
            return PipeWrite::Broken;
        };
        if pipe.readers == 0 {
            return PipeWrite::Broken;
        }
        if bytes.len() > PIPE_CAPACITY.saturating_sub(pipe.data.len()) {
            return PipeWrite::Full;
        }
        pipe.data.extend(bytes);
        PipeWrite::Wrote(bytes.len())
    }

    /// 容量制御を持たない古い OS パーソナリティ向けの従来経路。
    /// 読み手がいなければ `None`、それ以外は容量を見ずに書く。
    pub fn write_unbounded(&mut self, id: u64, bytes: &[u8]) -> Option<usize> {
        let pipe = self.get_mut(id)?;
        if pipe.readers == 0 {
            return None;
        }
        pipe.data.extend(bytes);
        Some(bytes.len())
    }

    /// 端の O_NONBLOCK。
    #[must_use]
    pub fn nonblock(&self, id: u64, read: bool) -> bool {
        self.get(id)
            .map(|pipe| {
                if read {
                    pipe.rd_nonblock
                } else {
                    pipe.wr_nonblock
                }
            })
            .unwrap_or(false)
    }

    /// 端の O_NONBLOCK を立てる/下ろす。対象がなければ偽。
    pub fn set_nonblock(&mut self, id: u64, read: bool, on: bool) -> bool {
        let Some(pipe) = self.get_mut(id) else {
            return false;
        };
        if read {
            pipe.rd_nonblock = on;
        } else {
            pipe.wr_nonblock = on;
        }
        true
    }

    /// 準備状態（読み端・書き端ごと）。対象がなければ hup のみ。
    #[must_use]
    pub fn ready(&self, id: u64, read: bool) -> Ready {
        let Some(pipe) = self.get(id) else {
            return Ready {
                hup: true,
                ..Ready::default()
            };
        };
        if read {
            Ready {
                read: !pipe.data.is_empty(),
                write: false,
                hup: pipe.writers == 0,
                err: false,
            }
        } else {
            Ready {
                read: false,
                write: pipe.readers > 0,
                hup: false,
                err: pipe.readers == 0,
            }
        }
    }

    fn get(&self, id: u64) -> Option<&Pipe> {
        self.pipes.iter().find(|pipe| pipe.id == id)
    }

    fn get_mut(&mut self, id: u64) -> Option<&mut Pipe> {
        self.pipes.iter_mut().find(|pipe| pipe.id == id)
    }
}

/// カーネル内ソケット対の端。socketpair(AF_UNIX) が作る全二重の器。
/// バイト流（SOCK_STREAM）では `in_*` が相手から届いたバイト列、
/// メッセージ（SOCK_DGRAM）ではメッセージ列である。
#[derive(Debug)]
pub struct PairSock {
    /// end A が読む箱。
    a_in: SockBox,
    /// end B が読む箱。
    b_in: SockBox,
    /// 各端を指す記述子の数。dup で増え、close で減る。
    a_open: u32,
    b_open: u32,
    a_nonblock: bool,
    b_nonblock: bool,
    /// shutdown(SHUT_RD/SHUT_WR) の状態。read は相手方向への
    /// 受け取りを止め、write は自分方向の送出を止める。
    a_rd_shut: bool,
    a_wr_shut: bool,
    b_rd_shut: bool,
    b_wr_shut: bool,
}

/// 一方向の中身。
#[derive(Debug)]
enum SockBox {
    /// バイト流。
    Stream(VecDeque<u8>),
    /// メッセージ境界を保つ列。
    Dgram(VecDeque<Vec<u8>>),
}

/// カーネル内 netlink ソケット（AF_NETLINK）。ホストへは素通しせず、
/// 仮想カーネルが応答を生成する器。メッセージ境界を保つ受信列を持ち、
/// 要求は ABI 側（os-linux）が解釈して応答を積む。
#[derive(Debug)]
pub struct NetlinkSock {
    /// カーネルが生成した応答メッセージの列。
    pub rx: std::collections::VecDeque<Vec<u8>>,
    /// bind した port id。0 はカーネル自動割り当て。
    pub pid: u32,
    /// bind したマルチキャストグループのビットマスク。
    pub groups: u32,
    /// bind 済みか。
    pub bound: bool,
    pub nonblock: bool,
    /// このソケットを指す記述子の数。dup で増え、close で減る。
    pub open: u32,
    /// netlink プロトコル番号（NETLINK_ROUTE=0 など）。
    pub protocol: u32,
}

impl NetlinkSock {
    #[must_use]
    pub fn new(protocol: u32) -> Self {
        Self {
            rx: std::collections::VecDeque::new(),
            pid: 0,
            groups: 0,
            bound: false,
            nonblock: false,
            open: 1,
            protocol,
        }
    }

    /// 受信列から 1 メッセージ取り出す。空なら None。
    pub fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.pop_front()
    }

    /// 応答を積む（ABI 側が要求を解釈して呼ぶ）。
    pub fn push_rx(&mut self, msg: Vec<u8>) {
        self.rx.push_back(msg);
    }

    /// poll/epoll の準備状態。
    #[must_use]
    pub fn ready(&self) -> Ready {
        Ready {
            read: !self.rx.is_empty(),
            write: true,
            ..Ready::default()
        }
    }
}

/// ソケット対のどちらの端か。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PairEnd {
    A,
    B,
}

impl PairEnd {
    fn peer(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

impl PairSock {
    /// 両端の開いた対を作る。`dgram` は SOCK_DGRAM。
    #[must_use]
    pub fn new(dgram: bool) -> Self {
        let box_ = || {
            if dgram {
                SockBox::Dgram(VecDeque::new())
            } else {
                SockBox::Stream(VecDeque::new())
            }
        };
        Self {
            a_in: box_(),
            b_in: box_(),
            a_open: 1,
            b_open: 1,
            a_nonblock: false,
            b_nonblock: false,
            a_rd_shut: false,
            a_wr_shut: false,
            b_rd_shut: false,
            b_wr_shut: false,
        }
    }

    fn inbox(&self, end: PairEnd) -> &SockBox {
        match end {
            PairEnd::A => &self.a_in,
            PairEnd::B => &self.b_in,
        }
    }

    fn inbox_mut(&mut self, end: PairEnd) -> &mut SockBox {
        match end {
            PairEnd::A => &mut self.a_in,
            PairEnd::B => &mut self.b_in,
        }
    }

    fn open(&self, end: PairEnd) -> bool {
        match end {
            PairEnd::A => self.a_open > 0,
            PairEnd::B => self.b_open > 0,
        }
    }

    fn nonblock(&self, end: PairEnd) -> bool {
        match end {
            PairEnd::A => self.a_nonblock,
            PairEnd::B => self.b_nonblock,
        }
    }

    /// 端を閉じる。dup 済みの端は残り数を減らすだけ。
    pub(super) fn close(&mut self, end: PairEnd) {
        match end {
            PairEnd::A => self.a_open = self.a_open.saturating_sub(1),
            PairEnd::B => self.b_open = self.b_open.saturating_sub(1),
        }
    }

    /// 端の複製（dup・fork）。残り数を増やす。
    pub fn dup(&mut self, end: PairEnd) {
        match end {
            PairEnd::A => self.a_open += 1,
            PairEnd::B => self.b_open += 1,
        }
    }

    /// shutdown(how)。0=SHUT_RD、1=SHUT_WR、2=SHUT_RDWR。
    /// 範囲外は false。
    pub fn shutdown(&mut self, end: PairEnd, how: u32) -> bool {
        if how > 2 {
            return false;
        }
        let (rd, wr) = match end {
            PairEnd::A => (&mut self.a_rd_shut, &mut self.a_wr_shut),
            PairEnd::B => (&mut self.b_rd_shut, &mut self.b_wr_shut),
        };
        if how != 1 {
            *rd = true;
        }
        if how != 0 {
            *wr = true;
        }
        true
    }

    /// 端の O_NONBLOCK。
    #[must_use]
    pub fn is_nonblock(&self, end: PairEnd) -> bool {
        self.nonblock(end)
    }

    /// 端の O_NONBLOCK を変える。
    pub fn set_nonblock(&mut self, end: PairEnd, on: bool) {
        match end {
            PairEnd::A => self.a_nonblock = on,
            PairEnd::B => self.b_nonblock = on,
        }
    }

    /// 端から読む。相手が閉じて箱も空なら Eof、空なら Empty。
    /// SHUT_RD 済みでも既に届いた分は読める。
    #[must_use]
    pub fn recv(&mut self, end: PairEnd, max: usize) -> PipeRead {
        // Linux は len=0 の recv を即 0 で返す。Empty にすると
        // 呼び出し側が阻止待ちにする。
        if max == 0 {
            return PipeRead::Bytes(Vec::new());
        }
        let rd_shut = match end {
            PairEnd::A => self.a_rd_shut,
            PairEnd::B => self.b_rd_shut,
        };
        let peer_open = self.open(end.peer());
        let inbox = self.inbox_mut(end);
        let empty = match inbox {
            SockBox::Stream(q) => q.is_empty(),
            SockBox::Dgram(q) => q.is_empty(),
        };
        if empty && (rd_shut || !peer_open) {
            return PipeRead::Eof;
        }
        let got = match inbox {
            SockBox::Stream(q) => {
                let n = max.min(q.len());
                q.drain(..n).collect()
            }
            SockBox::Dgram(q) => match q.pop_front() {
                Some(msg) => {
                    let n = max.min(msg.len());
                    msg[..n].to_vec()
                }
                None => Vec::new(),
            },
        };
        if got.is_empty() {
            PipeRead::Empty
        } else {
            PipeRead::Bytes(got)
        }
    }

    /// 端から相手へ送る。相手が閉じているか相手が受け取りを
    /// 止めていれば（SHUT_RD）None（EPIPE）。
    pub fn send(&mut self, end: PairEnd, bytes: &[u8]) -> Option<usize> {
        let wr_shut = match end {
            PairEnd::A => self.a_wr_shut,
            PairEnd::B => self.b_wr_shut,
        };
        let peer_rd_shut = match end.peer() {
            PairEnd::A => self.a_rd_shut,
            PairEnd::B => self.b_rd_shut,
        };
        if wr_shut || peer_rd_shut || !self.open(end.peer()) {
            return None;
        }
        match self.inbox_mut(end.peer()) {
            SockBox::Stream(q) => {
                q.extend(bytes.iter().copied());
                Some(bytes.len())
            }
            SockBox::Dgram(q) => {
                q.push_back(bytes.to_vec());
                Some(bytes.len())
            }
        }
    }

    /// 端の準備状態。
    #[must_use]
    pub fn ready(&self, end: PairEnd) -> Ready {
        let data = match self.inbox(end) {
            SockBox::Stream(q) => !q.is_empty(),
            SockBox::Dgram(q) => !q.is_empty(),
        };
        let wr_shut = match end {
            PairEnd::A => self.a_wr_shut,
            PairEnd::B => self.b_wr_shut,
        };
        let peer_rd_shut = match end.peer() {
            PairEnd::A => self.a_rd_shut,
            PairEnd::B => self.b_rd_shut,
        };
        let peer_open = self.open(end.peer());
        Ready {
            read: data,
            write: peer_open && !wr_shut && !peer_rd_shut,
            hup: !peer_open,
            err: false,
        }
    }
}
