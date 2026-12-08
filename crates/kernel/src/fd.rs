// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ファイル記述子。fd が指す対象を一つの多態な型で表す表と、
//! 対象の準備状態を集める機構。
//!
//! fd の対象は `FdTarget` で表し、表 `FdTable` が fd 番号（3 以降）から
//! 対象へ写す。パイプ・カーネル内ソケット対・eventfd・timerfd・
//! signalfd・epoll・memfd は仮想カーネル内の対象として `Rc` で共有し、
//! `dup`/`fork` で表の複製が同じ対象を指す。ホストのソケットは
//! `HostSock` として表に載る。
//!
//! fd 0-2（標準入出力）は各 OS パーソナリティの模型が担い、この表の
//! 範囲外である。

mod io;
mod pipe_sock;
mod table;
mod target;

#[cfg(test)]
mod tests;

pub use pipe_sock::{
    NetlinkSock, PIPE_CAPACITY, PairEnd, PairSock, PipeRead, PipeTable, PipeWrite,
};
pub use table::FdTable;
#[cfg(unix)]
pub use target::HostSockEnt;
pub use target::{
    EpollReg, EpollSet, EventState, FdEnt, FdKind, FdRead, FdSeek, FdTarget, FdWrite, MemFile,
    Ready, SignalState, TimerState,
};
