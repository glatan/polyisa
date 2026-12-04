// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 実行可能メモリ。JIT が生成したコードを置く領域。
//!
//! ブロックは共有 arena に bump 確保で置く。chunk は 1 つの backing
//! （Linux では memfd）を RX と RW に二重写像したもので、コードの
//! 書き込みと遅延パッチは RW 側へ、実行と読み出しは RX 側へ向ける。
//! 各写像はそれぞれ W^X を保ち、ブロック単位の mmap/mprotect は
//! 要らない（chunk ごとの確保だけ）。arena を使えない環境や
//! `POLYISA_JIT_NOARENA` では従来どおりブロックごとの RW→RX 写像に
//! 落ちる（そちらは書き込み中 RW、公開時 RX、patch の間だけ一時 RW）。
//! 命令キャッシュの同期はホスト命令が x86-64 の間は不要（他アーチの
//! JIT はまだ持たない）。

use std::sync::Arc;

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const PROT_EXEC: i32 = 4;

/// 領域の持ち方。`Owned` はブロック専用の写像（従来経路）、
/// `Slot` は共有 arena の chunk に確保した bump スロット。
enum Hold {
    Owned { ptr: *mut u8, cap: usize },
    Slot(Arc<arena::Chunk>),
}

impl Drop for Hold {
    fn drop(&mut self) {
        // Slot は Arc が chunk を解放する。bump は戻さない（ブロックの
        // 破棄で arena 内の領域は再利用しない。chunk 全体は最後の
        // スロットが死んだときにまとめて解除される）。
        if let Self::Owned { ptr, cap } = self {
            imp::unmap(*ptr, *cap);
        }
    }
}

/// コード置き場。`new` で確保し、`write` で機械語を置き、
/// `finalize` で実行可能にする。
pub struct ExecMem {
    /// 実行側（RX 写像）の先頭。
    xptr: *mut u8,
    /// 書き込み側の先頭。`Owned` では `xptr` と同じ番地。
    wptr: *mut u8,
    len: usize,
    cap: usize,
    hold: Option<Hold>,
}

impl ExecMem {
    /// `cap` バイトの書き込み可能な領域を確保する。
    /// ホストが実行可能メモリを持てないなら `None`。
    #[must_use]
    pub fn new(cap: usize) -> Option<Self> {
        let cap = cap.max(1);
        if let Some((ch, off)) = arena::slot(cap) {
            // SAFETY: slot が返した off..off+cap は chunk の内側。
            let (xptr, wptr) = unsafe { (ch.rx.add(off), ch.rw.add(off)) };
            return Some(Self {
                xptr,
                wptr,
                len: 0,
                cap,
                hold: Some(Hold::Slot(ch)),
            });
        }
        let ptr = imp::map_rw(cap)?;
        if ptr.is_null() {
            return None;
        }
        Some(Self {
            xptr: ptr,
            wptr: ptr,
            len: 0,
            cap,
            hold: Some(Hold::Owned { ptr, cap }),
        })
    }

    /// `code` を領域へ書く。`finalize` 前だけ書ける。
    pub fn write(&mut self, code: &[u8]) -> Option<()> {
        if code.len() > self.cap {
            return None;
        }
        // SAFETY: wptr は cap バイト書き込める領域で code はその内側に収まる。
        unsafe {
            core::ptr::copy_nonoverlapping(code.as_ptr(), self.wptr, code.len());
        }
        self.len = code.len();
        Some(())
    }

    /// 領域を実行可能にする。arena スロットは RX 写像が既にあるので
    /// 何もしない（`Owned` は RX へ切り替え、以後 `write` は失敗する）。
    pub fn finalize(mut self) -> Option<FinalMem> {
        if let Some(Hold::Owned { ptr, cap }) = &self.hold {
            imp::make_rx(*ptr, *cap)?;
        }
        imp::sync_icache(self.xptr, self.len);
        Some(FinalMem {
            ptr: self.xptr,
            len: self.len,
            hold: self.hold.take().expect("finalize は一度だけ"),
        })
    }
}

/// 実行可能になった領域。`ptr` から `len` バイトが機械語。
pub struct FinalMem {
    /// RX 側の先頭（エントリポイント）。
    ptr: *mut u8,
    len: usize,
    hold: Hold,
}

// SAFETY: 領域は独立に確保され、内容はコードだけ。
unsafe impl Send for FinalMem {}
// SAFETY: 通常経路は読み取りと実行のみ。書き換えは `patch` 経由で
// 呼び出し側が排他を保証する範囲でのみ行う。
unsafe impl Sync for FinalMem {}

impl FinalMem {
    /// 先頭のアドレス（エントリポイント）。
    #[must_use]
    pub fn ptr(&self) -> *const u8 {
        self.ptr.cast_const()
    }

    /// 置いたコードのバイト数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// 中身が空か。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 公開後の一時的な書き換え。`f` に書き込み可能な先頭ポインタを渡す。
    /// 遅延パッチで生成コードの遷移先を張り替えるために使う。
    /// arena スロットは RW 写像へ素通しで書く。`Owned` は書き込みの
    /// 間だけ `cap` バイトを RW、終わったら RX に戻す（同時に W と X
    /// は持たない）。
    pub fn patch(&self, f: impl FnOnce(*mut u8)) -> Option<()> {
        match &self.hold {
            Hold::Slot(ch) => {
                // SAFETY: ptr は ch の rx 写像の内側。rw は同じ backing の
                // 別写像なので同じオフセットが書き込み側の番地になる。
                let off = unsafe { self.ptr.offset_from(ch.rx) };
                // SAFETY: ch.rw は ch.rx と同じ大きさの写像であり、off は ch.rw の範囲内に収まる。
                f(unsafe { ch.rw.offset(off) });
            }
            Hold::Owned { ptr, cap } => {
                imp::protect(*ptr, *cap, PROT_READ | PROT_WRITE)?;
                f(*ptr);
                imp::protect(*ptr, *cap, PROT_READ | PROT_EXEC)?;
            }
        }
        imp::sync_icache(self.ptr, self.len);
        Some(())
    }
}

/// コード arena。大きめの chunk を確保してブロックを bump 配置する。
/// chunk は同一 backing を RX/RW に写像したペア（`imp::dual_map`）で、
/// 書き込み・パッチは RW 側へそのまま書ける。`POLYISA_JIT_NOARENA`
/// で切れる（比較検証用）。
mod arena {
    use std::sync::{Arc, Mutex, OnceLock};

    use super::imp;

    /// 1 つの chunk: 同一 backing の RX 写像と RW 写像。
    /// `rx`/`rw` は同じ物理ページの別番地。
    pub struct Chunk {
        pub rx: *mut u8,
        pub rw: *mut u8,
        pub cap: usize,
    }

    // SAFETY: 各スロットは排他に割り当てられ、書き込みは保持者だけが
    // 行う（`FinalMem::patch` の契約）。
    unsafe impl Send for Chunk {}
    // SAFETY: 同上。読み・実行は共有でよい。
    unsafe impl Sync for Chunk {}

    impl Drop for Chunk {
        fn drop(&mut self) {
            imp::unmap(self.rx, self.cap);
            imp::unmap(self.rw, self.cap);
        }
    }

    /// 確保中の chunk と bump 位置。Jit インスタンスを跨いで共有する
    /// （プロセス内のブロックは全部同じ arena に載る）。
    struct Cursor {
        ch: Option<Arc<Chunk>>,
        off: usize,
    }

    static CUR: Mutex<Cursor> = Mutex::new(Cursor { ch: None, off: 0 });

    /// `POLYISA_JIT_NOARENA` で arena を切って従来経路（ブロックごとの
    /// 写像）に戻す。
    fn disabled() -> bool {
        static V: OnceLock<bool> = OnceLock::new();
        *V.get_or_init(|| std::env::var_os("POLYISA_JIT_NOARENA").is_some())
    }

    /// chunk のサイズ。`POLYISA_JIT_ARENA_KB` で変えられる（試験用）。
    fn chunk_size() -> usize {
        static V: OnceLock<usize> = OnceLock::new();
        *V.get_or_init(|| {
            std::env::var("POLYISA_JIT_ARENA_KB")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .map_or(4 << 20, |k| (k << 10).max(64 << 10))
        })
    }

    /// `cap` バイトのスロットを切り出す。arena を使わない・使えない
    /// 場合は `None`（呼び出し側は専用写像に落ちる）。
    pub fn slot(cap: usize) -> Option<(Arc<Chunk>, usize)> {
        if disabled() {
            return None;
        }
        let size = chunk_size();
        // chunk の半分を超える巨大ブロックは専用写像のほうが損失が少ない。
        if cap > size / 2 {
            return None;
        }
        let mut cur = CUR.lock().ok()?;
        loop {
            if let Some(ch) = cur.ch.clone() {
                let off = (cur.off + 15) & !15;
                if off + cap <= ch.cap {
                    cur.off = off + cap;
                    return Some((ch, off));
                }
            }
            let (rx, rw, c) = imp::dual_map(size)?;
            cur.ch = Some(Arc::new(Chunk { rx, rw, cap: c }));
            cur.off = 0;
        }
    }
}

#[cfg(unix)]
mod imp {
    use std::ffi::c_void;

    use super::{PROT_EXEC, PROT_READ, PROT_WRITE};

    const MAP_PRIVATE: i32 = 2;
    #[cfg(target_os = "linux")]
    const MAP_SHARED: i32 = 1;
    #[cfg(target_os = "linux")]
    const MAP_ANON: i32 = 0x20;
    #[cfg(not(target_os = "linux"))]
    const MAP_ANON: i32 = 0x1000;

    unsafe extern "C" {
        // SAFETY: これらは OS の ABI に従う libc の関数。
        fn mmap(
            addr: *mut c_void,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            off: i64,
        ) -> *mut c_void;
        fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
        fn munmap(addr: *mut c_void, len: usize) -> i32;
        #[cfg(target_os = "linux")]
        fn memfd_create(name: *const u8, flags: u32) -> i32;
        #[cfg(target_os = "linux")]
        fn ftruncate(fd: i32, len: i64) -> i32;
        #[cfg(target_os = "linux")]
        fn close(fd: i32) -> i32;
    }

    /// 匿名の RW 領域を `cap` バイト確保する。
    pub fn map_rw(cap: usize) -> Option<*mut u8> {
        let cap = cap.max(1);
        // SAFETY: addr=None,fd=-1 の匿名写像。返り値は検査する。
        let p = unsafe {
            mmap(
                core::ptr::null_mut(),
                cap,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            )
        };
        if p.is_null() || p as isize == -1 {
            None
        } else {
            Some(p.cast())
        }
    }

    /// 同一 backing の `cap` バイトを RX と RW に二重写像する。
    /// (rx, rw, cap) を返す。memfd 相当の backing を持てない
    /// ホストでは `None`。
    #[cfg(target_os = "linux")]
    pub fn dual_map(cap: usize) -> Option<(*mut u8, *mut u8, usize)> {
        const MFD_CLOEXEC: u32 = 1;
        // SAFETY: name は NUL 終端。返り値は検査する。
        let fd = unsafe { memfd_create(c"polyisa-jit".as_ptr().cast(), MFD_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        let out = (|| {
            // SAFETY: fd は上で得た有効な fd。
            if unsafe { ftruncate(fd, cap as i64) } != 0 {
                return None;
            }
            // SAFETY: 同一 fd を MAP_SHARED で二度写像するので
            // RW 側の書き込みは RX 側から見える。
            let rx = unsafe {
                mmap(
                    core::ptr::null_mut(),
                    cap,
                    PROT_READ | PROT_EXEC,
                    MAP_SHARED,
                    fd,
                    0,
                )
            };
            if rx.is_null() || rx as isize == -1 {
                return None;
            }
            // SAFETY: fd は ftruncate 済みの有効な memfd で、addr=NULL のため既存写像と衝突しない。返り値は直後に検査する。
            let rw = unsafe {
                mmap(
                    core::ptr::null_mut(),
                    cap,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    fd,
                    0,
                )
            };
            if rw.is_null() || rw as isize == -1 {
                unmap(rx.cast(), cap);
                return None;
            }
            Some((rx.cast(), rw.cast(), cap))
        })();
        // SAFETY: fd は memfd_create が返した有効な fd で他に所有者がなく、写像は backing を保持しているため閉じてよい。
        unsafe { close(fd) };
        out
    }

    /// backing による二重写像を持たないホストでは `None`。
    #[cfg(all(unix, not(target_os = "linux")))]
    pub fn dual_map(_cap: usize) -> Option<(*mut u8, *mut u8, usize)> {
        None
    }

    /// `ptr` の `len` を R|X に変える。
    pub fn make_rx(ptr: *mut u8, len: usize) -> Option<()> {
        protect(ptr, len, PROT_READ | PROT_EXEC)
    }

    /// `ptr` の `len` のプロテクションを変える。公開済み領域の
    /// 一時的な書き換え（RW に戻してから RX へ戻す）に使う。
    pub fn protect(ptr: *mut u8, len: usize, prot: i32) -> Option<()> {
        // SAFETY: ptr,len は map_rw が確保した範囲。
        let r = unsafe { mprotect(ptr.cast(), len, prot) };
        if r == 0 { Some(()) } else { None }
    }

    pub fn unmap(ptr: *mut u8, len: usize) {
        // SAFETY: ptr,len は map_rw/dual_map が確保した範囲。
        unsafe { munmap(ptr.cast(), len.max(1)) };
    }

    /// 命令キャッシュの同期。x86-64 ホストでは不要。
    /// 他アーチのホストに JIT を持たせるときに実装する。
    pub fn sync_icache(_ptr: *mut u8, _len: usize) {}
}

#[cfg(not(unix))]
mod imp {
    /// Unix 以外は v1 では実行可能メモリを持たない。
    pub fn map_rw(_cap: usize) -> Option<*mut u8> {
        None
    }
    pub fn dual_map(_cap: usize) -> Option<(*mut u8, *mut u8, usize)> {
        None
    }
    pub fn make_rx(_ptr: *mut u8, _len: usize) -> Option<()> {
        None
    }
    pub fn protect(_ptr: *mut u8, _len: usize, _prot: i32) -> Option<()> {
        None
    }
    pub fn unmap(_ptr: *mut u8, _len: usize) {}
    pub fn sync_icache(_ptr: *mut u8, _len: usize) {}
}
