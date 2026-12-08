// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! `FdTable` の管理（割当・複製・クローズ・epoll 登録・待ち補助）である。

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use super::pipe_sock::{NetlinkSock, PairEnd, PairSock, PipeTable};
#[cfg(unix)]
use super::target::HostSockEnt;
use super::target::{
    EpollReg, EpollSet, EventState, FdEnt, FdTarget, MemFile, Ready, SignalState, TimerState,
};

/// fd が指す対象を多態な型で保持する表。ゲスト fd 3 以降に対応する。
/// パイプのバッファは表の内部に `Rc<RefCell>` で持ち、fork/dup で
/// 対象を共有する。標準入出力 (0/1/2) は含まない。
///
/// 表そのものが捨てられるときは `Drop` が各対象を閉じる。
/// `Drop`/`clear` の経路では閉じた結果としての待ち解除（他の
/// 表で眠る読み手・書き手の起床）は行わない。解除が要るときは
/// `take` で外して `close_target` の返り値を見ること。
#[derive(Debug)]
pub struct FdTable {
    ents: Vec<Option<FdEnt>>,
    /// パイプのバッファ。表の複製（fork）と共有する。
    pub(super) pipes: Rc<RefCell<PipeTable>>,
}

impl Drop for FdTable {
    /// 表ごと捨てる経路（止めたスレッドの解放など）でも端数を減らす。
    fn drop(&mut self) {
        let ents = std::mem::take(&mut self.ents);
        for slot in ents.into_iter().flatten() {
            self.close_target(&slot.target);
        }
    }
}

impl Default for FdTable {
    fn default() -> Self {
        Self {
            ents: Vec::new(),
            pipes: Rc::new(RefCell::new(PipeTable::default())),
        }
    }
}

impl FdTable {
    /// ゲスト fd に対応する配列添字。3 未満は範囲外として扱う。
    fn index(fd: u32) -> Option<usize> {
        fd.checked_sub(3).map(|i| i as usize)
    }

    /// パイプのバッファ表。
    #[must_use]
    pub fn pipes(&self) -> Rc<RefCell<PipeTable>> {
        Rc::clone(&self.pipes)
    }

    /// 開いているスロット数（空きを含む）。
    pub fn len(&self) -> usize {
        self.ents.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ents.is_empty()
    }

    /// エントリ。
    #[must_use]
    pub fn ent(&self, fd: u32) -> Option<&FdEnt> {
        Self::index(fd)
            .and_then(|i| self.ents.get(i))
            .and_then(|e| e.as_ref())
    }

    /// エントリ（可変）。
    pub fn ent_mut(&mut self, fd: u32) -> Option<&mut FdEnt> {
        Self::index(fd)
            .and_then(|i| self.ents.get_mut(i))
            .and_then(|e| e.as_mut())
    }

    /// 対象。
    #[must_use]
    pub fn target(&self, fd: u32) -> Option<&FdTarget> {
        self.ent(fd).map(|e| &e.target)
    }

    /// 対象（可変）。
    pub fn target_mut(&mut self, fd: u32) -> Option<&mut FdTarget> {
        self.ent_mut(fd).map(|e| &mut e.target)
    }

    /// 対象がホストのファイルならその参照。
    #[must_use]
    pub fn file(&self, fd: u32) -> Option<&std::fs::File> {
        match self.target(fd) {
            Some(FdTarget::File(f)) => Some(f),
            _ => None,
        }
    }

    /// 対象がホストのファイルならその可変参照。
    pub fn file_mut(&mut self, fd: u32) -> Option<&mut std::fs::File> {
        match self.target_mut(fd) {
            Some(FdTarget::File(f)) => Some(f),
            _ => None,
        }
    }

    /// 最下位の空きスロットに置き、ゲスト fd を返す。
    pub fn alloc(&mut self, target: FdTarget) -> u32 {
        self.alloc_ent(FdEnt {
            target,
            path: None,
            cloexec: false,
        })
    }

    /// エントリごと置く版。
    pub fn alloc_ent(&mut self, ent: FdEnt) -> u32 {
        match self.ents.iter().position(|e| e.is_none()) {
            Some(i) => {
                self.ents[i] = Some(ent);
                (3 + i) as u32
            }
            None => {
                self.ents.push(Some(ent));
                (3 + self.ents.len() - 1) as u32
            }
        }
    }

    /// ホストのファイルを置く版（従来の `alloc(Some(f))` 相当）。
    pub fn alloc_file(&mut self, f: std::fs::File) -> u32 {
        self.alloc(FdTarget::File(f))
    }

    /// 最初の空きスロットの添字（`free` が真のものだけ）。
    /// EMFILE の検査や並列表との調整に使う。
    #[must_use]
    pub fn first_hole_where(&self, mut free: impl FnMut(usize) -> bool) -> Option<usize> {
        self.ents
            .iter()
            .enumerate()
            .find(|(i, e)| e.is_none() && free(*i))
            .map(|(i, _)| i)
    }

    /// 空きスロットを `free` が真を返すものだけ使って置く
    /// （`F_DUPFD` の下限や呼び出し側の並列表との調整用）。
    /// 既存の穴に合うものがなければ、`free` が真になる番号まで
    /// 空きを詰めてから置く。
    pub fn alloc_where(&mut self, target: FdTarget, mut free: impl FnMut(usize) -> bool) -> u32 {
        let pos = self
            .ents
            .iter()
            .enumerate()
            .position(|(i, e)| e.is_none() && free(i));
        let i = match pos {
            Some(i) => i,
            None => {
                while !free(self.ents.len()) {
                    self.ents.push(None);
                }
                self.ents.push(None);
                self.ents.len() - 1
            }
        };
        self.ents[i] = Some(FdEnt {
            target,
            path: None,
            cloexec: false,
        });
        (3 + i) as u32
    }

    /// 指定のゲスト fd に置く。足りない分は空きで伸ばし、
    /// もともと入っていたエントリ（あれば）を返す。呼び出し側は
    /// 返されたパイプ端等に応じて待ちの解除を行う（dup2 規約）。
    /// 3 未満は何もしない。
    pub fn place(&mut self, fd: u32, target: FdTarget) -> Option<FdEnt> {
        self.place_ent(
            fd,
            FdEnt {
                target,
                path: None,
                cloexec: false,
            },
        )
    }

    /// `place` と同じだが、置き換えられた対象はその場で閉じる。
    /// パイプ端の待ち解除が要る呼び出し側は `take` + `close_target`
    /// + `place` を使う。
    pub fn place_close(&mut self, fd: u32, target: FdTarget) {
        if let Some(old) = self.place(fd, target) {
            let _ = self.close_target(&old.target);
        }
    }

    /// エントリごと置く版。
    pub fn place_ent(&mut self, fd: u32, ent: FdEnt) -> Option<FdEnt> {
        let i = Self::index(fd)?;
        while self.ents.len() <= i {
            self.ents.push(None);
        }
        self.ents[i].replace(ent)
    }

    /// epoll の入れ子を辿る深さの上限（Linux の EP_MAX_NESTS 相当）。
    pub(super) const EPOLL_MAX_DEPTH: u8 = 5;

    /// 指定のゲスト fd を外す。中身を返すので、呼び出し側は
    /// `close_target` でパイプ端の端数減らしと待ち解除を行う。
    pub fn take(&mut self, fd: u32) -> Option<FdEnt> {
        let i = Self::index(fd)?;
        self.ents.get_mut(i)?.take()
    }

    /// `take` して対象の後始末まで済ませる版。
    /// パイプ端の待ち解除が要る呼び出し側は `take` + `close_target`
    /// を使う。
    pub fn clear(&mut self, fd: u32) {
        if let Some(ent) = self.take(fd) {
            let _ = self.close_target(&ent.target);
        }
    }

    /// FD_CLOEXEC（F_GETFD の FD_CLOEXEC に対応）。
    #[must_use]
    pub fn cloexec(&self, fd: u32) -> bool {
        self.ent(fd).map(|e| e.cloexec).unwrap_or(false)
    }

    /// FD_CLOEXEC を立てる/下ろす（F_SETFD）。対象がなければ偽。
    pub fn set_cloexec(&mut self, fd: u32, on: bool) -> bool {
        match self.ent_mut(fd) {
            Some(ent) => {
                ent.cloexec = on;
                true
            }
            None => false,
        }
    }

    /// FD_CLOEXEC の立ったエントリをすべて外す（execve）。
    /// 対象は `close_target` していないので、呼び出し側が閉じる。
    pub fn take_cloexec(&mut self) -> Vec<FdTarget> {
        let mut out = Vec::new();
        for slot in &mut self.ents {
            if slot.as_ref().is_some_and(|e| e.cloexec)
                && let Some(old) = slot.take()
            {
                out.push(old.target);
            }
        }
        out
    }

    /// ゲスト fd にホストパスを覚える。3 未満は何もしない。
    pub fn remember_path(&mut self, fd: u32, path: String) {
        if let Some(ent) = self.ent_mut(fd) {
            ent.path = Some(path);
        }
    }

    /// ゲスト fd のパスを捨てる。範囲外と 3 未満は何もしない。
    pub fn forget_path(&mut self, fd: u32) {
        if let Some(ent) = self.ent_mut(fd) {
            ent.path = None;
        }
    }

    /// ゲスト fd に覚えたホストパス。
    pub fn path_of(&self, fd: u32) -> Option<&str> {
        self.ent(fd).and_then(|e| e.path.as_deref())
    }

    /// `take` などで外した対象を閉じる。パイプ端・ソケット対の端は
    /// 端数を減らし、epoll 集合なら登録されている対象も再帰的に
    /// 閉じる。返り値は閉じたパイプ端ごとの（パイプ id, 読み側を
    /// 起こす, 書き側を起こす）の列。
    pub fn close_target(&self, target: &FdTarget) -> Vec<(u64, bool, bool)> {
        let mut wakes = Vec::new();
        self.close_target_at(target, 0, &mut wakes);
        wakes
    }

    /// `close_target` の再帰。epoll 集合の中身を辿る深さは
    /// `EPOLL_MAX_DEPTH` で止める（循環・深すぎる入れ子は登録側が
    /// 拒否する規約だが、閉じる側でも暴走しない）。
    fn close_target_at(&self, target: &FdTarget, depth: u8, wakes: &mut Vec<(u64, bool, bool)>) {
        match target {
            FdTarget::PipeEnd { id, read } => {
                let (wr, ww) = self.pipes.borrow_mut().close(*id, *read);
                wakes.push((*id, wr, ww));
            }
            FdTarget::PairSock { pair, end } => {
                pair.borrow_mut().close(*end);
            }
            FdTarget::NetlinkSock(nl) => {
                let mut n = nl.borrow_mut();
                n.open = n.open.saturating_sub(1);
            }
            FdTarget::Epoll(set) if depth < Self::EPOLL_MAX_DEPTH && Rc::strong_count(set) == 1 => {
                // 集合の解体は最後の参照が閉じるときだけ行う。dup・
                // fork・他 epoll への登録で生きている間は保持する。
                let regs = std::mem::take(&mut set.borrow_mut().regs);
                for reg in regs {
                    self.close_target_at(&reg.target, depth + 1, wakes);
                }
            }
            _ => {}
        }
    }

    /// epoll 集合から鍵 `key` の登録を一つ外し、その対象を閉じる
    /// （EPOLL_CTL_DEL）。見つかれば真。
    pub fn epoll_del(&self, set: &Rc<RefCell<EpollSet>>, key: u64) -> bool {
        let reg = {
            let mut set = set.borrow_mut();
            let Some(i) = set.regs.iter().position(|r| r.key == key) else {
                return false;
            };
            set.regs.remove(i)
        };
        let _ = self.close_target(&reg.target);
        true
    }

    /// 開ファイルの複製を持つ表。fork した子の初期状態に使う。
    /// 複製に失敗した対象は空きスロットとして扱う。
    #[must_use]
    pub fn try_clone(&self) -> Self {
        let pipes = Rc::clone(&self.pipes);
        let ents = self
            .ents
            .iter()
            .map(|e| {
                e.as_ref().and_then(|ent| {
                    dup_target(&ent.target, &pipes).map(|target| FdEnt {
                        target,
                        path: ent.path.clone(),
                        cloexec: ent.cloexec,
                    })
                })
            })
            .collect();
        Self { ents, pipes }
    }

    /// fd を別の fd に複製する（dup/dup2/dup3・F_DUPFD）。
    /// 複製に失敗した対象は None。
    #[must_use]
    pub fn dup_target(&self, fd: u32) -> Option<FdTarget> {
        self.target(fd).and_then(|t| dup_target(t, &self.pipes))
    }

    /// 表の外（標準 fd など）にある対象を、この表の共有空間で
    /// 複製する。パイプ端は端数を増やす。
    #[must_use]
    pub fn dup_of(&self, t: &FdTarget) -> Option<FdTarget> {
        dup_target(t, &self.pipes)
    }

    /// パイプの一対を作る。（読み端, 書き端）の対象を返す。
    /// 呼び出し側が `alloc` してゲスト fd にする。
    pub fn pipe_pair(&mut self) -> (FdTarget, FdTarget) {
        let id = self.pipes.borrow_mut().open();
        (
            FdTarget::PipeEnd { id, read: true },
            FdTarget::PipeEnd { id, read: false },
        )
    }

    /// カーネル内 netlink ソケットを作る。呼び出し側が `alloc` する。
    pub fn netlink_sock(&mut self, protocol: u32) -> FdTarget {
        FdTarget::NetlinkSock(Rc::new(RefCell::new(NetlinkSock::new(protocol))))
    }

    /// カーネル内ソケット対（socketpair(AF_UNIX)）の両端。
    /// `dgram` は SOCK_DGRAM。呼び出し側が `alloc` する。
    pub fn socket_pair(&mut self, dgram: bool) -> (FdTarget, FdTarget) {
        let pair = Rc::new(RefCell::new(PairSock::new(dgram)));
        (
            FdTarget::PairSock {
                pair: Rc::clone(&pair),
                end: PairEnd::A,
            },
            FdTarget::PairSock {
                pair,
                end: PairEnd::B,
            },
        )
    }

    /// eventfd。`init` は初期値、`semaphore` は EFD_SEMAPHORE。
    pub fn eventfd(&self, init: u64, semaphore: bool) -> FdTarget {
        FdTarget::EventFd(Rc::new(EventState {
            count: Cell::new(init),
            semaphore,
            nonblock: Cell::new(false),
        }))
    }

    /// timerfd。deadline/interval は `TimerState` を直接入れる。
    pub fn timerfd(&self) -> FdTarget {
        FdTarget::TimerFd(Rc::new(RefCell::new(TimerState {
            deadline: None,
            interval: 0,
            expirations: 0,
            nonblock: false,
        })))
    }

    /// signalfd。`mask` は興味のあるシグナルのビット集合。
    pub fn signalfd(&self, mask: u64) -> FdTarget {
        FdTarget::SignalFd(Rc::new(SignalState {
            mask: Cell::new(mask),
            nonblock: Cell::new(false),
        }))
    }

    /// signalfd のマスクを入れ替える（signalfd(fd, mask) の更新経路）。
    /// 対象が signalfd でなければ偽。
    pub fn signalfd_mask(&mut self, fd: u32, mask: u64) -> bool {
        match self.target(fd) {
            Some(FdTarget::SignalFd(s)) => {
                s.mask.set(mask);
                true
            }
            _ => false,
        }
    }

    /// ホストソケットの対象。`sock` は `host::sock::socket` 等で
    /// 非阻止化済みのもの。`nonblock` はゲストが見る初期の
    /// O_NONBLOCK（SOCK_NONBLOCK 指定など）。
    #[cfg(unix)]
    pub fn host_sock(&self, sock: polyisa_host::SockFd, nonblock: bool) -> FdTarget {
        FdTarget::HostSock(Rc::new(HostSockEnt {
            sock,
            nonblock: Cell::new(nonblock),
            connecting: Cell::new(false),
        }))
    }

    /// fd が指すホストソケットの共有記述子。socket 系 syscall の
    /// 正準層が bind/connect/send 等を呼ぶために使う。
    #[cfg(unix)]
    #[must_use]
    pub fn host_sock_of(&self, fd: u32) -> Option<Rc<HostSockEnt>> {
        match self.target(fd) {
            Some(FdTarget::HostSock(s)) => Some(Rc::clone(s)),
            _ => None,
        }
    }

    /// fd が指すカーネル内ソケット対の端（pair と端の向き）。
    /// socketpair の送受・shutdown の正準層が使う。
    #[must_use]
    pub fn pair_of(&self, fd: u32) -> Option<(Rc<RefCell<PairSock>>, PairEnd)> {
        match self.target(fd) {
            Some(FdTarget::PairSock { pair, end }) => Some((Rc::clone(pair), *end)),
            _ => None,
        }
    }

    /// fd が指すカーネル内 netlink ソケット。
    #[must_use]
    pub fn netlink_of(&self, fd: u32) -> Option<Rc<RefCell<NetlinkSock>>> {
        match self.target(fd) {
            Some(FdTarget::NetlinkSock(nl)) => Some(Rc::clone(nl)),
            _ => None,
        }
    }

    /// epoll_create。
    pub fn epoll(&self) -> FdTarget {
        FdTarget::Epoll(Rc::new(RefCell::new(EpollSet::default())))
    }

    /// memfd_create。
    pub fn memfd(&self) -> FdTarget {
        FdTarget::MemFd(Rc::new(RefCell::new(MemFile::default())))
    }

    /// epoll 集合へ登録する（EPOLL_CTL_ADD/MOD。`target` は
    /// `dup_of` で複製済みのもの）。自分自身や循環になる登録は
    /// 偽を返す（このとき `target` はその場で閉じる）。
    pub fn epoll_add(
        &self,
        set: &Rc<RefCell<EpollSet>>,
        key: u64,
        target: FdTarget,
        events: u32,
        data: u64,
    ) -> bool {
        // 循環: 登録対象が epoll なら、その中（推移的）にこの集合が
        // 現れてはいけない。
        if let FdTarget::Epoll(inner) = &target
            && (Rc::ptr_eq(inner, set) || epoll_holds(inner, set, 0))
        {
            let _ = self.close_target(&target);
            return false;
        }
        let mut set = set.borrow_mut();
        if let Some(reg) = set.regs.iter_mut().find(|r| r.key == key) {
            // 同じ鍵は MOD 相当。対象は登録時のものを保つので、
            // 新しく渡された複製は閉じる。
            reg.events = events;
            reg.data = data;
            drop(set);
            let _ = self.close_target(&target);
            return true;
        }
        set.regs.push(EpollReg {
            key,
            target,
            events,
            data,
        });
        true
    }

    /// epoll_wait の一回分: 登録のうち準備のあるものを
    /// （events, data）で返す。レベルトリガ相当の再評価なので
    /// 毎回同じ並び（登録順）で同じ結果を返す。
    /// `now`/`pending` は `ready` と同じ時計・保留マスク。
    #[must_use]
    pub fn epoll_collect(
        &self,
        set: &Rc<RefCell<EpollSet>>,
        now: u64,
        pending: u64,
        max: usize,
    ) -> Vec<(u32, u64)> {
        let set = set.borrow();
        let mut out = Vec::new();
        for reg in &set.regs {
            let r = target_ready(&reg.target, &self.pipes, now, pending, 0);
            // LT 近似: events は興味側の値をそのまま、実際の成立は
            // read/write/err/hup に応じて POLL* ビットへ写す。
            let mut fired = 0u32;
            if r.read {
                fired |= 1; // POLLIN
            }
            if r.write {
                fired |= 4; // POLLOUT
            }
            if r.err {
                fired |= 8; // POLLERR
            }
            if r.hup {
                fired |= 0x10; // POLLHUP
            }
            if reg_events_match(reg.events, r) {
                out.push((fired & (reg.events | 8 | 0x10), reg.data));
                if out.len() >= max {
                    break;
                }
            }
        }
        out
    }

    /// fd が指す epoll 集合。epoll_ctl/epoll_wait の正準層が使う。
    #[must_use]
    pub fn epoll_of(&self, fd: u32) -> Option<Rc<RefCell<EpollSet>>> {
        match self.target(fd) {
            Some(FdTarget::Epoll(s)) => Some(Rc::clone(s)),
            _ => None,
        }
    }

    /// fd 待ちに使う最速の期限（ナノ秒）。TimerFd の deadline を
    /// 返し、epoll 集合は登録対象の期限の最小値を返す。
    /// 他の対象・無い fd では None。
    #[must_use]
    pub fn wait_deadline(&self, fd: u32) -> Option<u64> {
        self.deadline_of(self.target(fd)?, 0)
    }

    /// 対象の期限。epoll 集合は登録対象の期限を深さ制限つきで
    /// 再帰的にたどり、最小値を返す。
    fn deadline_of(&self, target: &FdTarget, depth: u8) -> Option<u64> {
        match target {
            FdTarget::TimerFd(s) => s.borrow().deadline,
            FdTarget::Epoll(set) if depth < Self::EPOLL_MAX_DEPTH => set
                .borrow()
                .regs
                .iter()
                .filter_map(|r| self.deadline_of(&r.target, depth + 1))
                .min(),
            _ => None,
        }
    }

    /// fd 待ちでホスト側を poll すべき生 fd の列。HostSock は
    /// `ev`（POLLIN/POLLOUT 値の興味ビット）をそのまま返し、
    /// epoll 集合は登録対象を興味イベントつきで展開する。
    /// それ以外の対象は空。
    #[cfg(unix)]
    #[must_use]
    pub fn host_watches(&self, fd: u32, ev: u32) -> Vec<(polyisa_host::RawFd, i16)> {
        let mut out = Vec::new();
        if let Some(t) = self.target(fd) {
            target_host_watches(t, ev, 0, &mut out);
        }
        out
    }
}

/// 対象の複製。dup・fork の表複製が使う。
/// 複製できない対象（ホストファイルの複製失敗）は None。
#[must_use]
fn dup_target(target: &FdTarget, pipes: &Rc<RefCell<PipeTable>>) -> Option<FdTarget> {
    match target {
        FdTarget::File(f) => f.try_clone().ok().map(FdTarget::File),
        FdTarget::PipeEnd { id, read } => {
            pipes.borrow_mut().dup(*id, *read);
            Some(FdTarget::PipeEnd {
                id: *id,
                read: *read,
            })
        }
        FdTarget::NetlinkSock(nl) => {
            nl.borrow_mut().open += 1;
            Some(FdTarget::NetlinkSock(Rc::clone(nl)))
        }
        FdTarget::PairSock { pair, end } => {
            pair.borrow_mut().dup(*end);
            Some(FdTarget::PairSock {
                pair: Rc::clone(pair),
                end: *end,
            })
        }
        #[cfg(unix)]
        FdTarget::HostSock(s) => Some(FdTarget::HostSock(Rc::clone(s))),
        FdTarget::EventFd(s) => Some(FdTarget::EventFd(Rc::clone(s))),
        FdTarget::TimerFd(s) => Some(FdTarget::TimerFd(Rc::clone(s))),
        FdTarget::SignalFd(s) => Some(FdTarget::SignalFd(Rc::clone(s))),
        FdTarget::Epoll(s) => Some(FdTarget::Epoll(Rc::clone(s))),
        FdTarget::MemFd(s) => Some(FdTarget::MemFd(Rc::clone(s))),
        FdTarget::Terminal(n) => Some(FdTarget::Terminal(Rc::clone(n))),
        FdTarget::Reserved => Some(FdTarget::Reserved),
    }
}

/// 単独の対象の準備状態（epoll が登録対象を評価するときに使う）。
#[must_use]
pub(super) fn target_ready(
    target: &FdTarget,
    pipes: &Rc<RefCell<PipeTable>>,
    now: u64,
    pending: u64,
    depth: u8,
) -> Ready {
    match target {
        FdTarget::File(_) | FdTarget::MemFd(_) => Ready {
            read: true,
            write: true,
            ..Ready::default()
        },
        FdTarget::Terminal(_) => Ready {
            read: true,
            write: true,
            ..Ready::default()
        },
        FdTarget::PipeEnd { id, read } => pipes.borrow().ready(*id, *read),
        FdTarget::PairSock { pair, end } => pair.borrow().ready(*end),
        FdTarget::NetlinkSock(nl) => nl.borrow().ready(),
        #[cfg(unix)]
        FdTarget::HostSock(s) => sock_ready(s.sock.ready()),
        FdTarget::EventFd(s) => {
            let count = s.count.get();
            Ready {
                read: count > 0,
                write: count < u64::MAX - 1,
                ..Ready::default()
            }
        }
        FdTarget::TimerFd(s) => s.borrow_mut().ready(now),
        FdTarget::SignalFd(s) => Ready {
            read: pending & s.mask.get() != 0,
            ..Ready::default()
        },
        FdTarget::Reserved => Ready::default(),
        FdTarget::Epoll(set) => {
            if depth >= FdTable::EPOLL_MAX_DEPTH {
                return Ready::default();
            }
            let set = set.borrow();
            let any = set.regs.iter().any(|reg| {
                reg_events_match(
                    reg.events,
                    target_ready(&reg.target, pipes, now, pending, depth + 1),
                )
            });
            Ready {
                read: any,
                ..Ready::default()
            }
        }
    }
}

/// 一つの対象について、ホスト側を poll すべき生 fd を `out` へ
/// 足す。epoll 集合は登録ごとの興味イベントで再帰展開する。
/// `ev` は POLLIN/POLLOUT 値の興味ビット。
#[cfg(unix)]
fn target_host_watches(
    target: &FdTarget,
    ev: u32,
    depth: u8,
    out: &mut Vec<(polyisa_host::RawFd, i16)>,
) {
    if depth > FdTable::EPOLL_MAX_DEPTH {
        return;
    }
    match target {
        FdTarget::HostSock(s) => out.push((s.sock.raw(), ev as i16)),
        FdTarget::Epoll(set) => {
            for reg in &set.borrow().regs {
                // EPOLLIN/PRI/RDNORM/RDBAND/RDHUP → POLLIN、
                // EPOLLOUT/WRNORM/WRBAND → POLLOUT。ERR/HUP は
                // ホストの poll が興味無しでも報告する。
                let ev = (u32::from(reg.events & 0x20C3 != 0))
                    | (u32::from(reg.events & 0x304 != 0) << 2);
                target_host_watches(&reg.target, ev, depth + 1, out);
            }
        }
        _ => {}
    }
}

/// `hay` の登録の中に `needle` の epoll 集合が（推移的に）含まれるか。
/// epoll_add の循環検査に使う。
fn epoll_holds(hay: &Rc<RefCell<EpollSet>>, needle: &Rc<RefCell<EpollSet>>, depth: u8) -> bool {
    if depth >= FdTable::EPOLL_MAX_DEPTH {
        return false;
    }
    hay.borrow().regs.iter().any(|reg| match &reg.target {
        FdTarget::Epoll(inner) => {
            Rc::ptr_eq(inner, needle) || epoll_holds(inner, needle, depth + 1)
        }
        _ => false,
    })
}

/// epoll の興味イベントと準備状態の照合。ERR・HUP は興味に
/// 無くても常に起こす。読み系は
/// IN/PRI/RDNORM/RDBAND/RDHUP=0x20C3、書き系は
/// OUT/WRNORM/WRBAND=0x304（asm-generic の値）。
pub(super) fn reg_events_match(events: u32, r: Ready) -> bool {
    r.err || r.hup || (r.read && events & 0x20C3 != 0) || (r.write && events & 0x304 != 0)
}

/// ホストの準備状態をこちらの型に写す。
#[cfg(unix)]
pub(super) fn sock_ready(r: polyisa_host::SockReady) -> Ready {
    Ready {
        read: r.read,
        write: r.write,
        hup: r.hup,
        err: r.err,
    }
}
