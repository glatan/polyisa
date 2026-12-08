// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! fd の対象種別（`FdTarget`・`FdEnt`・`Ready`・各種カーネル内状態）の定義である。

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::pipe_sock::{NetlinkSock, PairEnd, PairSock};

/// eventfd の共有状態。dup・fork で同じカウンタを指す。
#[derive(Debug)]
pub struct EventState {
    /// カウンタ。
    pub count: Cell<u64>,
    /// EFD_SEMAPHORE。読みが全量ではなく 1 だけ減らす。
    pub semaphore: bool,
    /// EFD_NONBLOCK。
    pub nonblock: Cell<bool>,
}

/// timerfd の共有状態。時計は呼び出し側の単調時計に対する
/// deadline として保持する（`now` を渡して readiness を判定する）。
#[derive(Debug)]
pub struct TimerState {
    /// 次の満了（ナノ秒、単調時計起点から）。None は停止。
    pub deadline: Option<u64>,
    /// 周期（ナノ秒）。0 は一回限り。
    pub interval: u64,
    /// 満了回数の累積。read はこの数を返して 0 に戻す。
    pub expirations: u64,
    /// TFD_NONBLOCK。
    pub nonblock: bool,
}

impl TimerState {
    /// 満了を `now`（同じ時計の今、ナノ秒）まで数えて溜める。
    /// 周期タイマは追いついた分だけ回数を足す。
    pub fn catch_up(&mut self, now: u64) {
        let Some(dl) = self.deadline else {
            return;
        };
        if now < dl {
            return;
        }
        if self.interval == 0 {
            self.expirations = self.expirations.saturating_add(1);
            self.deadline = None;
            return;
        }
        let n = (now - dl) / self.interval + 1;
        self.expirations = self.expirations.saturating_add(n);
        self.deadline = Some(dl + n * self.interval);
    }

    /// 準備状態。`now` は `catch_up` と同じ時計の今。
    #[must_use]
    pub fn ready(&mut self, now: u64) -> Ready {
        self.catch_up(now);
        Ready {
            read: self.expirations > 0,
            ..Ready::default()
        }
    }
}

/// epoll の登録集合。登録は監視対象の `FdTarget` の複製（dup 相当）
/// と興味イベントとユーザデータを持つ。`epoll_wait` は登録ごとに
/// 準備状態を再評価するレベルトリガとして動く。
///
/// 登録の追加は `FdTable::dup_of` で得た対象を `regs` に入れ、
/// 削除は `FdTable::epoll_del`（対象を閉じる）で行う。`regs` から
/// 直接抜くだけでは端数が減らず漏れる。
// 段階26 残件: EPOLLET・EPOLLONESHOT は LT 相当の近似。
#[derive(Debug, Default)]
pub struct EpollSet {
    /// （鍵 = 登録時の fd と同一対象を判別する印、監視対象、events、data）。
    pub regs: Vec<EpollReg>,
}

/// epoll_ctl で登録する一項目。
#[derive(Debug)]
pub struct EpollReg {
    /// 識別の鍵。dup で共有する対象は同じ鍵を持つ。
    pub key: u64,
    /// 監視対象。登録元の fd が閉じても対象自体は生きる。
    /// `FdTable::dup_of` で複製したものを置く。
    pub target: FdTarget,
    /// EPOLL* の興味イベント。
    pub events: u32,
    /// ユーザデータ（epoll_event.data）。
    pub data: u64,
}

/// signalfd の共有状態。dup・fork で同じマスクを指す。
#[derive(Debug, Default)]
pub struct SignalState {
    /// 興味のあるシグナルのビット集合。
    pub mask: Cell<u64>,
    /// SFD_NONBLOCK。
    pub nonblock: Cell<bool>,
}

/// memfd の共有状態。dup・fork で同じ中身とオフセットを指す。
// 段階26 残件: mmap による写像・F_ADD_SEALS は未実装。
#[derive(Debug, Default)]
pub struct MemFile {
    /// 中身。
    pub data: Vec<u8>,
    /// 共有オフセット（dup は同じ記述を指す規約）。
    pub pos: u64,
    /// O_NONBLOCK。メモリ上の対象なので意味はないが、F_GETFL が
    /// 正しく報告できるよう記録だけする。
    pub nonblock: bool,
}

/// ホストのソケット記述子とゲスト側の共有状態。ホストの fd は
/// 常に非阻止に保ち（ABI が阻止動作を待ちへ写す）、ゲストが
/// 見る O_NONBLOCK は `nonblock` に写す。dup では `Rc` を共有
/// するので非阻止旗も記述の規約どおり共有される。
#[cfg(unix)]
#[derive(Debug)]
pub struct HostSockEnt {
    /// ホストのソケット。
    pub sock: polyisa_host::SockFd,
    /// ゲストが見る O_NONBLOCK。
    pub nonblock: Cell<bool>,
    /// 非阻止 connect が進行中。再入は connect を呼ばず
    /// SO_ERROR で完了を読む（Linux の EALREADY 規約）。
    pub connecting: Cell<bool>,
}

/// fd が指す対象。一つの表が全種類を保持する。
///
/// `FdTarget` 自体は `Drop` で端数を減らさない。表の外に置いた
/// 複製（標準 fd の付け替え先、epoll の登録など）は、捨てる側が
/// `FdTable::close_target` を呼んで閉じる規約。
#[derive(Debug)]
pub enum FdTarget {
    /// ホストのファイル・ディレクトリ。
    File(std::fs::File),
    /// カーネル内パイプの端。バッファは `FdTable` が持つ `PipeTable`。
    PipeEnd { id: u64, read: bool },
    /// カーネル内 socketpair の端。
    PairSock {
        pair: Rc<RefCell<PairSock>>,
        end: PairEnd,
    },
    /// ホストのソケット。AF_UNIX パス・AF_INET/INET6 はこちら。
    /// `Rc` の中の `HostSockEnt` が dup で共有される（ファイル
    /// 記述の規約）。
    #[cfg(unix)]
    HostSock(Rc<HostSockEnt>),
    /// カーネル内 netlink ソケット。
    NetlinkSock(Rc<RefCell<NetlinkSock>>),
    /// eventfd の共有カウンタ。
    EventFd(Rc<EventState>),
    /// timerfd の共有状態。
    TimerFd(Rc<RefCell<TimerState>>),
    /// signalfd。読みは ABI の保留集合との照合なので器は
    /// マスクと O_NONBLOCK だけを持つ。dup で共有する。
    SignalFd(Rc<SignalState>),
    /// epoll の登録集合。
    Epoll(Rc<RefCell<EpollSet>>),
    /// memfd の共有中身。
    MemFd(Rc<RefCell<MemFile>>),
    /// 端末（/dev/tty）。中身は O_NONBLOCK。
    Terminal(Rc<Cell<bool>>),
    /// 番号だけを占有する場所取り。対象の実体は呼び出し側が別に
    /// 持つ（os-wasi の Dir/Preopen スロット）。dup は Reserved
    /// のまま番号を増やすだけで実体は複製しない。
    Reserved,
}

/// fd の対象種別。`fstat` の st_mode の種別ビットに使う。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FdKind {
    File,
    Dir,
    Fifo,
    Socket,
    Anon,
    Char,
}

impl FdTarget {
    /// 種別。
    #[must_use]
    pub fn kind(&self) -> FdKind {
        match self {
            Self::File(f) => {
                if f.metadata().map(|m| m.is_dir()).unwrap_or(false) {
                    FdKind::Dir
                } else {
                    FdKind::File
                }
            }
            Self::PipeEnd { .. } => FdKind::Fifo,
            Self::PairSock { .. } => FdKind::Socket,
            Self::NetlinkSock { .. } => FdKind::Socket,
            #[cfg(unix)]
            Self::HostSock(_) => FdKind::Socket,
            Self::EventFd(_) | Self::TimerFd(_) | Self::SignalFd(_) | Self::Epoll(_) => {
                FdKind::Anon
            }
            Self::MemFd(_) => FdKind::File,
            Self::Terminal(_) => FdKind::Char,
            Self::Reserved => FdKind::Anon,
        }
    }

    /// epoll 登録の識別鍵。同一の対象は同じ鍵を持つ
    /// （dup しても変わらない。File はホストの dev:ino）。
    #[must_use]
    pub fn epoll_key(&self) -> u64 {
        // 型ごとにキーの名前空間を分ける（パイプ id・ホスト fd・
        // inode・ポインタが同じ数域で衝突しないように上位ビットで
        // タグを付ける）。
        const TAG_PIPE: u64 = 1 << 60;
        #[cfg(unix)]
        const TAG_HOST: u64 = 2 << 60;
        const TAG_PTR: u64 = 3 << 60;
        const PTR_MASK: u64 = !(0xF << 60);
        match self {
            Self::File(f) => polyisa_host::fstat(f)
                .map(|s| (s.dev << 32) | s.ino)
                .unwrap_or(0),
            Self::PipeEnd { id, read } => TAG_PIPE | ((*id << 1) | u64::from(!read)),
            Self::PairSock { pair, end } => {
                let base = Rc::as_ptr(pair) as usize as u64 & PTR_MASK;
                TAG_PTR | (base << 1) | u64::from(*end == PairEnd::B)
            }
            #[cfg(unix)]
            Self::HostSock(s) => TAG_HOST | s.sock.raw() as u64,
            Self::NetlinkSock(s) => TAG_PTR | Rc::as_ptr(s) as usize as u64 & PTR_MASK,
            Self::EventFd(s) => TAG_PTR | Rc::as_ptr(s) as usize as u64 & PTR_MASK,
            Self::TimerFd(s) => TAG_PTR | Rc::as_ptr(s) as usize as u64 & PTR_MASK,
            Self::SignalFd(s) => TAG_PTR | Rc::as_ptr(s) as usize as u64 & PTR_MASK,
            Self::Epoll(s) => TAG_PTR | Rc::as_ptr(s) as usize as u64 & PTR_MASK,
            Self::MemFd(s) => TAG_PTR | Rc::as_ptr(s) as usize as u64 & PTR_MASK,
            Self::Terminal(n) => TAG_PTR | Rc::as_ptr(n) as usize as u64 & PTR_MASK,
            Self::Reserved => 0,
        }
    }
}

/// 準備状態。`poll` の revents に写す。
#[derive(Clone, Copy, Default, Debug)]
pub struct Ready {
    /// 読み可（POLLIN）。
    pub read: bool,
    /// 書き可（POLLOUT）。
    pub write: bool,
    /// 切断（POLLHUP）。
    pub hup: bool,
    /// エラー（POLLERR）。
    pub err: bool,
}

/// fd のスロット。対象と、記述子ごとの旗と、覚えたパスを持つ。
#[derive(Debug)]
pub struct FdEnt {
    /// 対象。
    pub target: FdTarget,
    /// openat が開いたホストパス（getdents/readlink のため）。
    pub path: Option<String>,
    /// FD_CLOEXEC。execve で掃討する。
    pub cloexec: bool,
}

/// `read` の結果。
#[derive(Debug)]
pub enum FdRead {
    /// 読めたバイト列（空は `max == 0` のときだけ来る。EOF は `Eof`）。
    Bytes(Vec<u8>),
    /// カウンタ系対象の読み出し値（eventfd・timerfd）。
    /// バイト列への直列化はゲストのエンディアンを知る呼び出し側が行う。
    Count(u64),
    /// 末端。
    Eof,
    /// データなし。非阻止なら EAGAIN、阻止なら待ち。
    Empty,
    /// ディレクトリに対する read（EISDIR）。
    IsDir,
    /// 読み取りの向きでない fd（EBADF）。
    BadFd,
    /// この対象は read を受けない（EINVAL。epoll 等）。
    Inval,
    /// ホスト側のエラー（errno に写す値は呼び出し側で決める）。
    Host(std::io::Error),
}

/// `write` の結果。
#[derive(Debug)]
pub enum FdWrite {
    /// 書けたバイト数。
    Done(usize),
    /// 相手がいない（EPIPE）。
    Pipe,
    /// これ以上受け取れない。非阻止なら EAGAIN、阻止なら待ち。
    Full,
    /// 書き込みの向きでない fd（EBADF）。
    BadFd,
    /// この対象は write を受けない（EINVAL）。
    Inval,
    /// ホスト側のエラー。
    Host(std::io::Error),
}

/// `lseek` の結果。
#[derive(Debug)]
pub enum FdSeek {
    /// 新しいオフセット。
    Pos(u64),
    /// シークできない対象（ESPIPE）。
    Pipe,
    /// whence や結果位置の不正（EINVAL）。
    Inval,
    /// ホスト側のエラー。
    Host(std::io::Error),
}
