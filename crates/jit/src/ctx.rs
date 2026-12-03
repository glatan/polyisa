// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 生成コードと Rust の間の実行時コンテキスト。
//!
//! ブロック呼び出しは `RtCtx` へのポインタ 1 つを取る。
//! 出口の種類・例外の情報・次の番地をここに書き戻す。
//! 配置は `#[repr(C)]` で、コード生成は `offset_of!` で番地を求める。

use polyisa_sem::{ExceptionKind, GuestException};

/// 実行時コンテキスト。全フィールド 8 バイトの素直な配置。
#[repr(C)]
pub struct RtCtx {
    /// `InterpBackend` へのポインタ。実行中だけ有効。
    pub backend: usize,
    /// `backend.state` の先頭。生成コードはここから状態を読み書きする。
    pub state: usize,
    /// 出口が決めた次の番地。
    pub pc: u64,
    /// トラップ処理の既定の再開点（例外を起こした命令の直後）。
    pub next: u64,
    /// 出口の種類。0=継続、1=例外、2=未実装。
    pub code: u64,
    /// `ExceptionKind` の番号。
    pub exc_kind: u64,
    /// ISA 固有の例外コード。
    pub exc_code: u64,
    /// bit0: `exc_addr` が有効、bit1: 遅延スロット内。
    pub exc_flags: u64,
    /// 例外の関係するアドレス。
    pub exc_addr: u64,
    /// コードのページに書き込んだ（ブロックの破棄要求）。
    pub invalidate: u64,
    /// メモリの shadow TLB の先頭。load の高速経路が直接引く。
    pub tlb_base: u64,
    /// 連結フック（`fn(*mut RtCtx, pc) -> entry1 or 0`）。0 なら連結しない。
    /// 生成コードは Next 出口でこれを呼び、0 以外なら返った番地へ
    /// 直接 jmp する（遷移でホストへ帰らない機械連結）。
    pub chain_hook: usize,
    /// `chain_hook` の読む不透明データ。`Jit` が ChainScope を指す。
    pub chain_data: usize,
    /// 連鎖の頭が push 直後に退避した rsp。epilogue はここから戻す。
    pub chain_sp: u64,
    /// 現在のフレームのバイト数。連結先はこれ以下を要求する。
    pub chain_frame: u64,
    /// この連鎖で消費した guest 命令数。フックが遷移ごとに加算する。
    pub chain_insns: u64,
    /// 連鎖の命令数上限（software 連結の量子と同じ）。
    pub chain_budget: u64,
    /// フック経由で実行したブロック数（`ran` 統計への加算用）。
    pub chain_ran: u64,
    /// 連鎖の有効性を表すエポック。`chain_site` の張り替え済み
    /// ジャンプはこれと一致したときだけ発火する。
    /// `Jit` の invalidate・世代・空間・fs/gs・モードの変化で値が変わる。
    /// 0 なら連結を試みない（site の EPO=0 未パッチと区別するため
    /// 呼び出し側は必ず非 0 に正規化する）。
    pub chain_epoch: u64,
    /// `chain_lookup` の呼び出し回数（遅延パッチが効くと増えない）。
    pub chain_calls: u64,
    /// パッチサイトを書き換えた回数。
    pub chain_patches: u64,
    /// 直前に fast path が検査した load ページの番号。
    /// u64::MAX は空（ページ番号は 2^52 未満なので衝突しない）。
    /// 一致すれば `mem_ld_delta` でホスト番地を直接作れる。
    /// 写像・直接書き込み可否を変えうるヘルパーは呼び出し後に
    /// 生成コードがここへ u64::MAX を書き戻す（nuke）。
    pub mem_ld_page: u64,
    /// `mem_ld_page` のページの host 差分（host_addr = guest + delta）。
    pub mem_ld_delta: u64,
    /// store 側のページ番号。検査した許可が W+DIRECT_W まで含む点が
    /// load 側と違うため別項目にする。
    pub mem_st_page: u64,
    /// `mem_st_page` の host 差分。
    pub mem_st_delta: u64,
}

/// 遅延パッチサイトのレイアウト。x64 生成側と `chain_lookup` が共有する
/// 固定オフセット（site 先頭からのバイト）。変えるときは両方一緒に変える。
pub mod chain_site {
    /// `add qword [rbx+chain_insns], imm32` の imm32 の位置。
    pub const INSNS: usize = 93;
    /// 遷移の期待 pc（`ctrl` と比較する）。
    pub const EXP: usize = 114;
    /// パッチした時点の `chain_epoch`。0 は未パッチ。
    pub const EPO: usize = 122;
    /// 連結先の要求フレームバイト数。
    pub const REQ: usize = 130;
    /// 直跳び先の絶対番地（連結先の chain entry）。
    pub const TGT: usize = 138;
    /// 張り替えの累計。多コンテキストでエポックが交互するサイトは
    /// 上限で張り替えを打ち止めし、束縛済み側だけ直跳びに残す。
    pub const CNT: usize = 146;
    /// site 先頭からデータ末端まで（範囲検査用）。
    pub const LEN: usize = 154;
}

/// 例外を起こした命令の情報を `RtCtx` に書く。
pub fn write_exc(ctx: &mut RtCtx, e: GuestException) {
    ctx.exc_kind = kind_code(e.kind);
    ctx.exc_code = e.code;
    ctx.exc_flags = u64::from(e.addr.is_some()) | (u64::from(e.in_delay_slot) << 1);
    ctx.exc_addr = e.addr.unwrap_or(0);
}

/// `RtCtx` の例外フィールドから `GuestException` を戻す。
pub fn read_exc(ctx: &RtCtx) -> GuestException {
    GuestException {
        kind: code_kind(ctx.exc_kind),
        code: ctx.exc_code,
        addr: (ctx.exc_flags & 1 != 0).then_some(ctx.exc_addr),
        in_delay_slot: ctx.exc_flags & 2 != 0,
    }
}

/// `ExceptionKind` の番号（生成コードに焼くため固定で振る）。
fn kind_code(k: ExceptionKind) -> u64 {
    match k {
        ExceptionKind::Undefined => 0,
        ExceptionKind::PageFault => 1,
        ExceptionKind::Align => 2,
        ExceptionKind::DivZero => 3,
        ExceptionKind::Fp => 4,
        ExceptionKind::Break => 5,
        ExceptionKind::Trap => 6,
        ExceptionKind::Protection => 7,
    }
}

fn code_kind(c: u64) -> ExceptionKind {
    match c {
        1 => ExceptionKind::PageFault,
        2 => ExceptionKind::Align,
        3 => ExceptionKind::DivZero,
        4 => ExceptionKind::Fp,
        5 => ExceptionKind::Break,
        6 => ExceptionKind::Trap,
        7 => ExceptionKind::Protection,
        _ => ExceptionKind::Undefined,
    }
}
