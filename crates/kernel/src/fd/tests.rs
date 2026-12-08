// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ファイル記述子表の単体テストである。

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::*;

fn event_state(semaphore: bool) -> Rc<EventState> {
    Rc::new(EventState {
        count: Cell::new(0),
        semaphore,
        nonblock: Cell::new(false),
    })
}

#[test]
fn pipe_write_read_then_eof_when_writer_closes() {
    let mut t = FdTable::default();
    let (rd, wr) = t.pipe_pair();
    let r = t.alloc(rd);
    let w = t.alloc(wr);
    assert!(matches!(t.write(w, b"hi"), FdWrite::Done(2)));
    assert!(matches!(t.read(r, 4), FdRead::Bytes(b) if b == b"hi"));
    assert!(matches!(t.read(r, 1), FdRead::Empty));
    t.clear(w);
    assert!(matches!(t.read(r, 1), FdRead::Eof));
}

#[test]
fn pipe_dup_end_holds_count_until_last_close() {
    let mut t = FdTable::default();
    let (rd, wr) = t.pipe_pair();
    let r = t.alloc(rd);
    let w = t.alloc(wr);
    let w2 = t.alloc(t.dup_target(w).unwrap());
    t.clear(w);
    // 複製した書き端が残る限り読み側に EOF は来ない。
    assert!(!t.ready(r, 0, 0).hup);
    assert!(matches!(t.write(w2, b"x"), FdWrite::Done(1)));
    t.clear(w2);
    assert!(t.ready(r, 0, 0).hup);
}

#[test]
fn pairsock_dup_end_survives_original_close() {
    let mut t = FdTable::default();
    let pair = Rc::new(RefCell::new(PairSock::new(false)));
    let a = t.alloc(FdTarget::PairSock {
        pair: Rc::clone(&pair),
        end: PairEnd::A,
    });
    let b = t.alloc(FdTarget::PairSock {
        pair: Rc::clone(&pair),
        end: PairEnd::B,
    });
    let a2 = t.alloc(t.dup_target(a).unwrap());
    t.clear(a);
    // 複製が残るので B からはまだ送れる。
    assert!(matches!(t.write(b, b"x"), FdWrite::Done(1)));
    t.clear(a2);
    assert!(matches!(t.write(b, b"x"), FdWrite::Pipe));
}

#[test]
fn pairsock_peer_shut_rd_makes_send_pipe() {
    let mut t = FdTable::default();
    let pair = Rc::new(RefCell::new(PairSock::new(false)));
    let b = t.alloc(FdTarget::PairSock {
        pair: Rc::clone(&pair),
        end: PairEnd::B,
    });
    pair.borrow_mut().shutdown(PairEnd::A, 0);
    assert!(matches!(t.write(b, b"x"), FdWrite::Pipe));
}

#[test]
fn eventfd_count_read_and_semaphore() {
    let mut t = FdTable::default();
    let e = t.alloc(FdTarget::EventFd(event_state(false)));
    assert!(matches!(t.write_eventfd(e, 5), FdWrite::Done(8)));
    assert!(matches!(t.read(e, 8), FdRead::Count(5)));
    assert!(matches!(t.read(e, 8), FdRead::Empty));
    // 8 バイト未満は EINVAL。
    assert!(matches!(t.read(e, 4), FdRead::Inval));

    let s = t.alloc(FdTarget::EventFd(event_state(true)));
    let _ = t.write_eventfd(s, 3);
    assert!(matches!(t.read(s, 8), FdRead::Count(1)));
    assert!(matches!(t.read(s, 8), FdRead::Count(1)));
}

#[test]
fn timerfd_catch_up_one_shot_and_periodic() {
    let mut one = TimerState {
        deadline: Some(100),
        interval: 0,
        expirations: 0,
        nonblock: false,
    };
    one.catch_up(50);
    assert_eq!(one.expirations, 0);
    one.catch_up(150);
    assert_eq!(one.expirations, 1);
    assert_eq!(one.deadline, None);

    let mut per = TimerState {
        deadline: Some(100),
        interval: 10,
        expirations: 0,
        nonblock: false,
    };
    per.catch_up(145);
    assert_eq!(per.expirations, 5);
    assert_eq!(per.deadline, Some(150));
}

#[test]
fn memfd_write_seek_read() {
    let mut t = FdTable::default();
    let m = t.alloc(FdTarget::MemFd(Rc::new(RefCell::new(MemFile::default()))));
    assert!(matches!(t.write(m, b"hello"), FdWrite::Done(5)));
    assert!(matches!(t.seek(m, 0, 0), FdSeek::Pos(0)));
    assert!(matches!(t.read(m, 8), FdRead::Bytes(b) if b == b"hello"));
    assert!(matches!(t.seek(m, -1, 2), FdSeek::Pos(4)));
    assert!(matches!(t.read(m, 8), FdRead::Bytes(b) if b == b"o"));
}

#[test]
fn alloc_where_pads_until_free() {
    let mut t = FdTable::default();
    let fd = t.alloc_where(FdTarget::Reserved, |i| 3 + i >= 100);
    assert_eq!(fd, 100);
    assert!(t.ent(100).is_some());
}

#[test]
fn take_cloexec_takes_only_marked() {
    let mut t = FdTable::default();
    let keep = t.alloc(FdTarget::Reserved);
    let drop_ = t.alloc(FdTarget::Reserved);
    assert!(t.set_cloexec(drop_, true));
    let taken = t.take_cloexec();
    assert_eq!(taken.len(), 1);
    assert!(t.ent(keep).is_some());
    assert!(t.ent(drop_).is_none());
}

#[test]
fn try_clone_shares_pipe_counts() {
    let mut t = FdTable::default();
    let (rd, wr) = t.pipe_pair();
    let r = t.alloc(rd);
    let w = t.alloc(wr);
    assert!(matches!(t.write(w, b"hi"), FdWrite::Done(2)));
    let mut child = t.try_clone();
    // 親が読み端を閉じても、子の複製がある限り書ける。
    t.clear(r);
    assert!(matches!(child.write(w, b"!"), FdWrite::Done(1)));
    assert!(matches!(child.read(r, 8), FdRead::Bytes(b) if b == b"hi!"));
}

#[test]
fn place_close_closes_displaced_reader() {
    let mut t = FdTable::default();
    let (rd, wr) = t.pipe_pair();
    let r = t.alloc(rd);
    let w = t.alloc(wr);
    t.place_close(r, FdTarget::Reserved);
    assert!(matches!(t.write(w, b"x"), FdWrite::Pipe));
}

#[test]
fn epoll_del_closes_registered_target() {
    let mut t = FdTable::default();
    let set = Rc::new(RefCell::new(EpollSet::default()));
    let (rd, wr) = t.pipe_pair();
    let key = rd.epoll_key();
    let w = t.alloc(wr);
    // 登録は dup 相当。表の読み端とは別に数を持つ。
    set.borrow_mut().regs.push(EpollReg {
        key,
        target: t.dup_of(&rd).unwrap(),
        events: 1,
        data: 0,
    });
    let r = t.alloc(rd);
    assert!(t.epoll_del(&set, key));
    assert!(!t.epoll_del(&set, key));
    // 登録分は閉じたが表の読み端が残るのでまだ書ける。
    assert!(matches!(t.write(w, b"x"), FdWrite::Done(1)));
    t.clear(r);
    assert!(matches!(t.write(w, b"x"), FdWrite::Pipe));
}

#[test]
fn close_target_returns_pipe_wake_for_reader_loss() {
    let mut t = FdTable::default();
    let (rd, wr) = t.pipe_pair();
    let id = match &rd {
        FdTarget::PipeEnd { id, .. } => *id,
        _ => unreachable!(),
    };
    let _w = t.alloc(wr);
    let r = t.alloc(rd);
    let ent = t.take(r).unwrap();
    let wakes = t.close_target(&ent.target);
    assert!(wakes.iter().any(|&(i, _r, w)| i == id && w));
}
