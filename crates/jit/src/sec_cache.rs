// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 内容ハッシュで索引する二次翻訳キャッシュ（clock 退避）と統計報告である。

use polyisa_engine::interp::InterpBackend;
use polyisa_ir::Recorded;

use crate::verify::verify_enabled;
use crate::{Jit, Translate, backend};

/// secondary cache の総エントリ数上限。実行可能メモリが無制限に
/// 増えないよう止める。超えた分は単に登録しない（従来どおり毎回
/// 翻訳するだけで正しさには無関係）。
// Gap: GAP-0102
fn sec_cap() -> usize {
    static V: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        std::env::var("POLYISA_JIT_SECCAP")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(262_144)
    })
}

/// `mem` の `start..end` を fetch アクセスで読んで FNV-1a で
/// ハッシュする。読めない範囲があれば `None`（その候補は外れ扱い）。
fn hash_fetch(mem: &polyisa_mem::AddressSpace, start: u64, end: u64) -> Option<u64> {
    const ACC: polyisa_mem::Access = polyisa_mem::Access {
        endian: polyisa_mem::Endian::Le,
        align: polyisa_mem::Align::Natural,
        kind: polyisa_mem::AccessKind::Fetch,
    };
    if end <= start {
        return None;
    }
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    let mut buf = [0u8; 256];
    let mut a = start;
    while a < end {
        let n = ((end - a) as usize).min(buf.len());
        mem.read(polyisa_mem::VirtAddr(a), &mut buf[..n], ACC)
            .ok()?;
        for &x in &buf[..n] {
            h = (h ^ u64::from(x)).wrapping_mul(0x0100_0000_01b3);
        }
        a += n as u64;
    }
    Some(h)
}

/// `sec_find` の結果。ミスの理由を `sec_miss_*` で分類するため分ける。
pub(crate) enum SecFind {
    /// 内容の合うエントリの index。
    Hit(usize),
    /// `ck` にエントリ自体がない（まだ記録されていないか、evict 済み）。
    NoEntry,
    /// エントリはあるが fs/gs が全候補で不一致。
    Seg,
    /// fs/gs の合う候補はあるが内容ハッシュが全て不一致
    /// （読めない範囲を含む候補もこちら）。
    Hash,
}

/// secondary cache のエントリ。`blocks` が世代・空間 ID で無効に
/// なるのに対し、こちらはブロックのバイト列のハッシュで引くので
/// execve やコード書き換えを跨いで翻訳を再利用できる。正しさの根拠:
/// 参照時に現在のメモリ内容からハッシュを取り直すので、内容が変われ
/// ば必ず外れて再翻訳される。
pub(crate) struct Sec {
    /// 記録が読んだ範囲の終端（`rec.fall`）。`entry` は鍵の pc。
    pub(crate) end: u64,
    /// 記録時の `entry..end` のバイト列ハッシュ。
    pub(crate) hash: u64,
    /// ブロックが埋め込んだ fs/gs ベース（使った分だけ）。
    pub(crate) fs: Option<u64>,
    pub(crate) gs: Option<u64>,
    /// ブロックの guest 命令数。
    pub(crate) insns: u32,
    /// 挿入順の番号。退避巡回（`sec_ring`）の指す対象を特定する。
    pub(crate) seq: u64,
    /// 再利用された回数。一度も hit していないエントリは
    /// 単発ブロックの可能性が高く、上限到達時の eviction 対象にする。
    pub(crate) hits: u32,
    /// 挿入後まだ退避巡回を経ていない。若いエントリは hit していなくても
    /// 1 回の巡回までは生き残る（挿入直後に再利用機会が来る前に
    /// 掃除で消えるのを防ぐ）。
    pub(crate) young: bool,
    /// 記録結果。機械語の再利用が効かない下位経路（IR 解釈）や
    /// verify の keep 用に残す。コンパイル済みになったら verify
    /// 以外では捨ててエントリを軽くする。`ircache`/`blocks` と
    /// `Rc` で共有して再エントリの複製を避ける。
    pub(crate) rec: Option<std::rc::Rc<polyisa_ir::Recorded>>,
    /// コンパイル済みなら機械語。`blocks` と `Rc` で共有する。
    pub(crate) code: Option<std::rc::Rc<backend::Compiled>>,
}

impl Jit {
    /// M6 計装の集約（POLYISA_STATS 出力用）。per-space 再暖機の定量:
    /// 空間ごとの初訪・コンパイル数、secondary hit の内訳（機械語の
    /// そのまま再利用 / 記録のみ再利用）、コンパイルの起因、同一内容の
    /// 再コンパイル（fs/gs 違い・同 pc 別内容）を返す。
    #[must_use]
    pub fn m6_report(&self) -> String {
        let dup_contents = self
            .compiles_per_content
            .values()
            .filter(|&&n| n > 1)
            .count();
        let excess: u64 = self
            .compiles_per_content
            .values()
            .map(|&n| u64::from(n.saturating_sub(1)))
            .sum();
        let max_per_space = self.compiles_per_space.values().copied().max().unwrap_or(0);
        format!(
            "first_visits={} spaces={} spaces_w_compile={} max_compiles_per_space={} sec_hit_code={} sec_hit_rec={} compile_via rec={} noent={} seg={} hash={} dup_contents={} excess_compiles={} ninv={}",
            self.first_visits,
            self.spaces_seen.len(),
            self.compiles_per_space.len(),
            max_per_space,
            self.sec_hit_code,
            self.sec_hit_rec,
            self.compile_via_rec,
            self.compile_via_noent,
            self.compile_via_seg,
            self.compile_via_hash,
            dup_contents,
            excess,
            self.ninv,
        )
    }

    /// JIT 構造のメモリ見積もり（診断。単位はバイトと件数）。
    /// Vec の capacity ベースで、FastMap/HashMap の overhead は
    /// エントリ当たり 40B の近似。機械語は mmap なので含まない。
    #[must_use]
    pub fn mem_report(&self) -> String {
        let ir_bytes_of = |r: &polyisa_ir::Recorded| {
            r.ir.ops.capacity() * core::mem::size_of::<polyisa_ir::Inst>() + r.ir.wids.capacity()
        };
        let mut nblocks = 0usize;
        let mut blocks_ir = 0usize;
        let mut blocks_ir_n = 0usize;
        for cell in self.blocks.values() {
            nblocks += 1;
            if let Some(r) = &cell.1 {
                blocks_ir += ir_bytes_of(r);
                blocks_ir_n += 1;
            }
        }
        let mut nsec = 0usize;
        let mut sec_ir = 0usize;
        let mut sec_ir_n = 0usize;
        for v in self.secondary.values() {
            for sec in v.iter() {
                nsec += 1;
                if let Some(r) = &sec.rec {
                    sec_ir += ir_bytes_of(r);
                    sec_ir_n += 1;
                }
            }
        }
        let mut nirc = 0usize;
        let mut irc_ir = 0usize;
        for r in self.ircache.values() {
            nirc += 1;
            irc_ir += ir_bytes_of(r);
        }
        format!(
            "blocks={} blocks_ir_mb={} blocks_ir_n={} sec={} sec_ir_mb={} sec_ir_n={} ircache={} irc_ir_mb={} hot={} cold={}",
            nblocks,
            blocks_ir / 1048576,
            blocks_ir_n,
            nsec,
            sec_ir / 1048576,
            sec_ir_n,
            nirc,
            irc_ir / 1048576,
            self.hot.len(),
            self.cold.len()
        )
    }

    /// secondary cache の参照。`ck` の候補のうち、ブロックが使う
    /// fs/gs が現在値と一致し、かつ現在のメモリ内容のハッシュが
    /// 記録時と一致するものを返す。ミスの理由も分類して返す。
    pub(crate) fn sec_find<T: Translate>(
        &self,
        b: &InterpBackend,
        t: &T,
        ck: u64,
        pc: u64,
    ) -> SecFind {
        let Some(v) = self.secondary.get(&ck) else {
            return SecFind::NoEntry;
        };
        let (fs, gs) = t.seg_bases(b);
        let mut seg_ok = false;
        for (i, e) in v.iter().enumerate() {
            if !(e.fs.is_none_or(|x| x == fs) && e.gs.is_none_or(|x| x == gs)) {
                continue;
            }
            seg_ok = true;
            if hash_fetch(&b.mem, pc, e.end) == Some(e.hash) {
                return SecFind::Hit(i);
            }
        }
        if seg_ok { SecFind::Hash } else { SecFind::Seg }
    }

    /// secondary cache への登録。`rec` のバイト列（entry..fall）を
    /// 現在のメモリからハッシュして内容鍵の一部にする。
    pub(crate) fn sec_insert<T: Translate>(
        &mut self,
        b: &InterpBackend,
        t: &T,
        ck: u64,
        pc: u64,
        rec: &std::rc::Rc<Recorded>,
        code: Option<std::rc::Rc<backend::Compiled>>,
    ) {
        let Some(hash) = hash_fetch(&b.mem, pc, rec.fall) else {
            return;
        };
        if code.is_some() {
            *self.compiles_per_content.entry((ck, hash)).or_insert(0) += 1;
        }
        if self.sec_len >= sec_cap() && !self.sec_evict_one() {
            // clock が一周しても退避対象がない = 全部が直近に再利用
            // された働いているキャッシュなので挿入を諦める。
            self.sec_dropped += 1;
            return;
        }
        let su = t.seg_used();
        self.sec_seq += 1;
        let seq = self.sec_seq;
        self.sec_ring.push_back((ck, seq));
        // 機械語付きなら verify 以外では記録を持たない（エントリを軽くする）。
        let keep_rec = code.is_none() || verify_enabled() || self.verify;
        self.secondary.entry(ck).or_default().push(Sec {
            end: rec.fall,
            hash,
            fs: su.fs,
            gs: su.gs,
            insns: rec.insns,
            seq,
            hits: 0,
            young: true,
            rec: keep_rec.then(|| std::rc::Rc::clone(rec)),
            code,
        });
        self.sec_len += 1;
    }

    /// cap 到達時に挿入順で 1 エントリ退避する。退避対象は
    /// 「一度も hit せず、1 回の巡回猶予も経た」エントリに限る
    /// （再利用実績のあるエントリは保護する）。保護されたものは
    /// 末尾へ回し直す。探索は定数個で打ち切り（次の挿入時に続きから
    /// 進む）ので、見つからなければ挿入側が諦める。打ち切らないと
    /// 全エントリが生きている状態で挿入ごとに全走査になってしまう。
    fn sec_evict_one(&mut self) -> bool {
        for _ in 0..64 {
            let Some((ck, seq)) = self.sec_ring.pop_front() else {
                return false;
            };
            let Some(v) = self.secondary.get_mut(&ck) else {
                continue; // 既に消えたエントリの残骸
            };
            let Some(i) = v.iter().position(|e| e.seq == seq) else {
                continue;
            };
            let e = &mut v[i];
            if e.hits > 0 {
                // 再利用実績あり: 保護して末尾へ回し直す。
                self.sec_ring.push_back((ck, seq));
                continue;
            }
            if e.young {
                // 挿入直後: 猶予を 1 回だけ与えて末尾へ回し直す。
                e.young = false;
                self.sec_ring.push_back((ck, seq));
                continue;
            }
            v.remove(i);
            if v.is_empty() {
                self.secondary.remove(&ck);
            }
            self.sec_len -= 1;
            self.sec_evicted += 1;
            return true;
        }
        false
    }
}
