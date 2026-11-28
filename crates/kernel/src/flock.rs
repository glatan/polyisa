// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! POSIX のバイトレンジロック（fcntl F_GETLK/F_SETLK/F_SETLKW）。
//!
//! ロックは fd ではなくプロセスとファイルに対して張られる。ファイルの
//! 同一性はホストの (dev, ino) で見る。fork の子はロックを継がず、
//! close はそのファイルに対するプロセスのロックを全部外す
//! （別の fd から取ったロックも。POSIX のclose 意味論）。

use std::collections::BTreeMap;

/// ホストファイルの同一性（dev, ino）。
pub type FileKey = (u64, u64);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug)]
struct Ent {
    owner: u64,
    start: u64,
    /// 排他端。`u64::MAX` はファイル末尾までの開いた区間。
    end: u64,
    kind: Kind,
}

/// システムで一つのロック表。プロセス表と同じく Rc で共有する。
#[derive(Clone, Debug, Default)]
pub struct FlockTable {
    files: BTreeMap<FileKey, Vec<Ent>>,
}

/// F_GETLK の競合報告。
#[derive(Clone, Copy, Debug)]
pub struct Conflict {
    pub start: u64,
    pub end: u64,
    pub write: bool,
    pub pid: u64,
}

fn overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

impl FlockTable {
    /// `owner` 以外の競合するロックを一つ返す。読みは書きとだけ、
    /// 書きはどちらとも競合する。len==0 は末尾までとして処理済みとする。
    #[must_use]
    pub fn conflict(
        &self,
        file: FileKey,
        owner: u64,
        start: u64,
        end: u64,
        write: bool,
    ) -> Option<Conflict> {
        let ents = self.files.get(&file)?;
        ents.iter()
            .filter(|e| e.owner != owner)
            .filter(|e| overlap(start, end, e.start, e.end))
            .filter(|e| write || e.kind == Kind::Write)
            .map(|e| Conflict {
                start: e.start,
                end: e.end,
                write: e.kind == Kind::Write,
                pid: e.owner,
            })
            .next()
    }

    /// ロックを張る/変える/外す。`kind` は Some なら張る、None なら外す。
    /// 所有者の既存ロックとの重なりは POSIX どおり分割・縮小する。
    pub fn apply(&mut self, file: FileKey, owner: u64, start: u64, end: u64, write: Option<bool>) {
        let ents = self.files.entry(file).or_default();
        let mut next: Vec<Ent> = Vec::with_capacity(ents.len() + 1);
        for e in ents.iter().copied() {
            if e.owner != owner || !overlap(start, end, e.start, e.end) {
                next.push(e);
                continue;
            }
            // 重なりを除いた残りを保つ（両側に裂けることがある）。
            if e.start < start {
                next.push(Ent {
                    start: e.start,
                    end: start.min(e.end),
                    ..e
                });
            }
            if e.end > end {
                next.push(Ent {
                    start: end.max(e.start),
                    end: e.end,
                    ..e
                });
            }
        }
        if let Some(w) = write {
            next.push(Ent {
                owner,
                start,
                end,
                kind: if w { Kind::Write } else { Kind::Read },
            });
        }
        if next.is_empty() {
            self.files.remove(&file);
        } else {
            *ents = next;
        }
    }

    /// close の意味論: このファイルに対する owner のロックを全部外す。
    /// どの fd から取ったロックかは問わない。
    pub fn release_file(&mut self, file: FileKey, owner: u64) {
        if let Some(ents) = self.files.get_mut(&file) {
            ents.retain(|e| e.owner != owner);
            if ents.is_empty() {
                self.files.remove(&file);
            }
        }
    }

    /// ロックが一つもないか。close 時の fstat を省く判定に使う。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// プロセスの終了時に全ファイルのロックを外す保険。
    pub fn release_owner(&mut self, owner: u64) {
        let keys: Vec<FileKey> = self.files.keys().copied().collect();
        for k in keys {
            self.release_file(k, owner);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setlk_getlk_unlock() {
        let mut t = FlockTable::default();
        let f = (1, 2);
        t.apply(f, 10, 100, 200, Some(true));
        // 他人の読みは書きと競合する。
        assert!(t.conflict(f, 11, 150, 160, false).is_some());
        // 自分は競合しない。
        assert!(t.conflict(f, 10, 150, 160, false).is_none());
        // 範囲外は競合しない。
        assert!(t.conflict(f, 11, 0, 100, true).is_none());
        // 外すと競合は消える。
        t.apply(f, 10, 100, 200, None);
        assert!(t.conflict(f, 11, 150, 160, true).is_none());
    }

    #[test]
    fn split_preserves_sides() {
        let mut t = FlockTable::default();
        let f = (1, 2);
        t.apply(f, 10, 0, 1000, Some(true));
        // 中央を外すと両側が残る。
        t.apply(f, 10, 400, 600, None);
        assert!(t.conflict(f, 11, 500, 510, false).is_none());
        assert!(t.conflict(f, 11, 100, 110, false).is_some());
        assert!(t.conflict(f, 11, 700, 710, false).is_some());
    }

    #[test]
    fn read_read_no_conflict() {
        let mut t = FlockTable::default();
        let f = (1, 2);
        t.apply(f, 10, 0, 100, Some(false));
        assert!(t.conflict(f, 11, 0, 100, false).is_none());
        assert!(t.conflict(f, 11, 0, 100, true).is_some());
    }

    #[test]
    fn close_releases_all() {
        let mut t = FlockTable::default();
        let f = (1, 2);
        t.apply(f, 10, 0, 100, Some(true));
        t.apply(f, 10, 200, 300, Some(true));
        t.release_file(f, 10);
        assert!(t.conflict(f, 11, 0, 1000, true).is_none());
    }
}
