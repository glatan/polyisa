// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ゲストページの物理フレーム表現（共有ゼロページと遅延読込）である。

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::PAGE_SIZE;
use crate::diag::{LAZY_FILL_BYTES, LAZY_FILL_PAGES, frame_alloc, frame_free};

/// file-backed ページの遅延 fill 元。`file` は写像時に複製した
/// ハンドルを想定し、ゲスト fd の close 後も読める。
#[derive(Clone, Debug)]
pub(crate) struct FileBacking {
    pub(crate) file: Arc<std::fs::File>,
    /// このページの先頭に対応するファイルオフセット。
    pub(crate) offset: u64,
    /// 有効バイト数（`PAGE_SIZE` 以下）。残りはゼロ（BSS）。
    pub(crate) len: u32,
}

/// フレームの実体。`Lazy` は初アクセスで 1 ページぶんだけ読む。
///
/// 共有（fork や TLB 項目の複製）のまま fill しても内容は裏付けが
/// 決める値で同じなので、実体化は Arc の内側（`OnceCell`）で行い
/// 兄弟からも見えるようにする（ページキャッシュの近似）。書き込みで
/// 私物化するときだけ `make_mut` が実体を新しい Vec へ移す（COW）。
#[derive(Debug)]
enum FrameData {
    /// 実体化済み。
    Real(Vec<u8>),
    /// 遅延 fill。`bytes` は初アクセスで満たされ、`faulted` は
    /// 読み出し失敗の記録（以後のアクセスは PageFault 扱い）。
    Lazy {
        backing: FileBacking,
        bytes: std::sync::OnceLock<Vec<u8>>,
        faulted: std::sync::atomic::AtomicBool,
    },
}

impl Clone for FrameData {
    fn clone(&self) -> Self {
        match self {
            Self::Real(v) => {
                let v = v.clone();
                frame_alloc(v.len() as u64);
                Self::Real(v)
            }
            Self::Lazy {
                backing,
                bytes,
                faulted,
            } => {
                // OnceLock の複製は初期化済みなら中の Vec を写す
                // （新しい確保）。生存量の帳簿に乗せる。
                let bytes = bytes.clone();
                if bytes.get().is_some() {
                    frame_alloc(PAGE_SIZE);
                }
                Self::Lazy {
                    backing: backing.clone(),
                    bytes,
                    faulted: std::sync::atomic::AtomicBool::new(faulted.load(Ordering::Relaxed)),
                }
            }
        }
    }
}

impl Drop for FrameData {
    fn drop(&mut self) {
        match self {
            Self::Real(v) => frame_free(v.len() as u64),
            // fill 済みの lazy は Vec を抱えている。take 済み
            // （ensure_real で実体を移した）なら確保は移動していて
            // ここでは減らさない。
            Self::Lazy { bytes, .. } => {
                if bytes.get().is_some() {
                    frame_free(PAGE_SIZE);
                }
            }
        }
    }
}

/// lazy ページの実体を用意する。`backing.len` まで読み、残りはゼロ。
/// IO エラーは `faulted` に記録して全ゼロのページを返す（呼び出し側が
/// `faulted()` で PageFault にする）。
fn fill_page(backing: &FileBacking, faulted: &std::sync::atomic::AtomicBool) -> Vec<u8> {
    // backing の File は写像が専有する独立ハンドルで、位置の
    // 消費者は fill だけ。ただし複製ハンドルはファイル位置を共有
    // し、同一ファイルの別写像のハンドルとも位置を共有しうるので、
    // 全 fill を大域錠に掛けてシークと読み出しを直列にする
    // （pread 相当）。fill は初アクセス 1 回だけなので競合は稀。
    use std::io::{Read as _, Seek as _, SeekFrom};
    static FILL_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _g = FILL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut v = vec![0u8; PAGE_SIZE as usize];
    let want = backing.len as usize;
    let mut done = 0usize;
    while done < want {
        let pos = backing.offset + done as u64;
        let r = (&backing.file as &std::fs::File)
            .seek(SeekFrom::Start(pos))
            .and_then(|_| (&backing.file as &std::fs::File).read(&mut v[done..want]));
        match r {
            Ok(0) => break,
            Ok(n) => {
                done += n;
                LAZY_FILL_BYTES.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(_) => {
                faulted.store(true, Ordering::Relaxed);
                break;
            }
        }
    }
    LAZY_FILL_PAGES.fetch_add(1, Ordering::Relaxed);
    frame_alloc(PAGE_SIZE);
    v
}

/// 4 KiB のゲストのデータ。複数のアドレス空間で共有できる。
///
/// `has_code`・`shared_file` はこの構体自身の印で、共有バッファ
/// （`Arc`）の内側には入らない。複製は Arc だけを共有するため、
/// 片方の印替えや COW が他方に波及することはない。
#[derive(Clone, Debug)]
pub struct PageFrame {
    data: Arc<FrameData>,
    /// デコード済みのブロックを含む。書き込みは低速経路を通る。
    pub has_code: bool,
    /// 共有のファイル写像に属する。書き戻しの対象になる。
    pub shared_file: bool,
}

impl PageFrame {
    /// ゼロ埋めのフレームを作る。
    #[must_use]
    pub fn zeroed() -> Self {
        frame_alloc(PAGE_SIZE);
        Self {
            data: Arc::new(FrameData::Real(vec![0u8; PAGE_SIZE as usize])),
            has_code: false,
            shared_file: false,
        }
    }

    /// 全 anon ページで共有するゼロフレーム。静的に 1 本保持するので
    /// 参照数は常に 2 以上になり、直接書き込み可（`JIT_TLB_DIRECT_W`）
    /// の対象にはならない。書き込みは `make_mut` の COW で私物化される。
    pub(crate) fn shared_zero() -> Self {
        static ZERO: std::sync::OnceLock<Arc<FrameData>> = std::sync::OnceLock::new();
        let data = Arc::clone(ZERO.get_or_init(|| {
            frame_alloc(PAGE_SIZE);
            Arc::new(FrameData::Real(vec![0u8; PAGE_SIZE as usize]))
        }));
        Self {
            data,
            has_code: false,
            shared_file: false,
        }
    }

    /// ファイル裏付けの遅延フレーム。初アクセスで `backing` を読む。
    pub(crate) fn lazy(backing: FileBacking) -> Self {
        Self {
            data: Arc::new(FrameData::Lazy {
                backing,
                bytes: std::sync::OnceLock::new(),
                faulted: std::sync::atomic::AtomicBool::new(false),
            }),
            has_code: false,
            shared_file: false,
        }
    }

    /// 内容を指定して作る。長さは [`PAGE_SIZE`] とする。
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != PAGE_SIZE as usize {
            return None;
        }
        frame_alloc(PAGE_SIZE);
        Some(Self {
            data: Arc::new(FrameData::Real(bytes.to_vec())),
            has_code: false,
            shared_file: false,
        })
    }

    /// 読み出し専用のバイト列。lazy フレームはここで実体化する。
    /// fill に失敗していれば全ゼロを返す（`faulted` で判定する）。
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match &*self.data {
            FrameData::Real(v) => v,
            FrameData::Lazy {
                backing,
                bytes,
                faulted,
            } => bytes.get_or_init(|| fill_page(backing, faulted)),
        }
    }

    /// lazy fill に失敗したフレームか。アクセス側は PageFault にする
    /// （実 OS の SIGBUS 相当）。未 fill ならここで fill を確定させる。
    #[must_use]
    pub fn faulted(&self) -> bool {
        match &*self.data {
            FrameData::Real(_) => false,
            FrameData::Lazy { faulted, .. } => {
                let _ = self.as_slice();
                faulted.load(Ordering::Relaxed)
            }
        }
    }

    /// 実体化済みか。lazy 裏付けの未アクセスページは false。
    /// fill は起こさない。MAP_SHARED の書き戻しが未タッチページを
    /// 省くために使う。
    #[must_use]
    pub fn is_materialized(&self) -> bool {
        match &*self.data {
            FrameData::Real(_) => true,
            FrameData::Lazy { bytes, .. } => bytes.get().is_some(),
        }
    }

    /// 実体を `Real` にする。lazy フレームは fill を確定させてから
    /// 実体を取り出す（共有なら内容を写した私物にする）。
    fn ensure_real(&mut self) {
        if matches!(&*self.data, FrameData::Real(_)) {
            return;
        }
        // 共有のまま OnceCell を満たしても内容は同じ（設計は
        // FrameData のコメント）。失敗は faulted に残り、呼び出し側の
        // faulted() が PageFault にする。
        let _ = self.as_slice();
        if Arc::strong_count(&self.data) == 1 {
            // 独占なら Vec をそのまま取り出して Real に換える。
            let taken = match Arc::get_mut(&mut self.data) {
                Some(FrameData::Lazy { bytes, .. }) => bytes.take(),
                _ => None,
            };
            if let Some(v) = taken {
                self.data = Arc::new(FrameData::Real(v));
                return;
            }
        }
        let v = self.as_slice().to_vec();
        frame_alloc(v.len() as u64);
        self.data = Arc::new(FrameData::Real(v));
    }

    /// 書き込み用に取り出す。共有されているときは複製する（COW）。
    pub fn make_mut(&mut self) -> &mut Vec<u8> {
        self.has_code = false;
        self.ensure_real();
        match Arc::make_mut(&mut self.data) {
            FrameData::Real(v) => v,
            FrameData::Lazy { .. } => unreachable!("ensure_real が Real にする"),
        }
    }

    /// 共有の参照数。COW の判定に使う。
    #[must_use]
    pub fn strong_count(&self) -> usize {
        Arc::strong_count(&self.data)
    }
}
