// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 Linux のネットワーク系システムコールスタブ（無状態ハンドラ）。
//!
//! 段階 5（ネットワークと待ち合わせ）以前の暫定として `EPERM` を返す `socket` 系スタブを扱う実装である。

use super::*;
use crate::TrapOutcome;
use polyisa_engine::bare::BareEnv;
use polyisa_guest_x86::sem::Gpr;

/// socket 系。[ユーザーモード](../../../docs/architecture/os-layer.md) の
/// 「Linux のシステムコールの実装の段階」の段階 5（ネットワークと待ち合わせ）までの
/// 暫定で常に EPERM。失敗形のアプレット合わせに使う。
pub fn sys_socket(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    set64(env, Gpr(0), cx.neg(EPERM));
    Some(TrapOutcome::Handled)
}

/// socketpair。`sys_socket` に委ねる。
pub fn sys_socketpair(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

/// bind。`sys_socket` に委ねる。
pub fn sys_bind(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

/// connect。`sys_socket` に委ねる。
pub fn sys_connect(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

/// sendto。`sys_socket` に委ねる。
pub fn sys_sendto(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

/// recvfrom。`sys_socket` に委ねる。
pub fn sys_recvfrom(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}

/// getsockname。`sys_socket` に委ねる。
pub fn sys_getsockname(env: &mut BareEnv, cx: &SysCtx) -> Option<TrapOutcome> {
    sys_socket(env, cx)
}
