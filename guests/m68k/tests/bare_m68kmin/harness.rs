// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! m68k 結合テスト用の共通ハーネスと補助関数群である（環境初期化・コード/データ配置・EA 値変換）。

use polyisa_engine::bare::BareEnv;
use polyisa_guest_m68k::CpuState;
use polyisa_guest_m68k::ea::Ea;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};

/// データ読み出し（BE・自然整列）のテスト用アクセス。
pub(crate) const DRD: Access = Access {
    endian: Endian::Be,
    align: Align::Natural,
    kind: AccessKind::DataRead,
};

pub(crate) fn env() -> BareEnv {
    BareEnv::new(core::mem::size_of::<CpuState>())
}

/// 命令拡張語を書き込むためのマッピング済み環境。
pub(crate) fn env_with_code(words: &[u16]) -> BareEnv {
    let mut env = env();
    // 拡張語は Fetch として読むので X を含める。
    env.backend
        .mem
        .map(VirtAddr(0x1000), 1, polyisa_mem::Perms(0b111))
        .unwrap();
    let mut bytes = Vec::new();
    for w in words {
        bytes.extend_from_slice(&w.to_be_bytes());
    }
    env.backend.mem.write(VirtAddr(0x1000), &bytes).unwrap();
    env
}

/// 命令語（0x1000）に加えて 0x4000 にデータページを写像する。
pub(crate) fn env_with_data(words: &[u16], data: &[u8]) -> BareEnv {
    let mut env = env_with_code(words);
    env.backend
        .mem
        .map(VirtAddr(0x4000), 1, polyisa_mem::Perms::RW)
        .unwrap();
    env.backend.mem.write(VirtAddr(0x4000), data).unwrap();
    env
}

/// `Ea` の結果を検査用の値にする。
pub(crate) fn ea_value(ea: Ea<polyisa_engine::interp::InterpBackend>) -> u64 {
    match ea {
        Ea::D(n) => 0xD000 + u64::from(n),
        Ea::A(n) => 0xA000 + u64::from(n),
        Ea::Addr(a) => a,
        Ea::Imm(v) => u64::from(v),
    }
}
