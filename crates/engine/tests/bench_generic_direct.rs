// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ジェネリックな命令意味論と直接実装の性能比較ベンチマーク。
//!
//! 代表的な命令について `InterpBackend` 経由と直接の整数演算の実行時間を比較する。
//! このテスト自体は実行時間の長短で合否を変えない（決定的な検証ではない）。
//!
//! 計測結果と判断の背景は [命令意味論・実行エンジン・JIT](../../../docs/architecture/execution.md)
//! を参照。数値を更新したらそちらも合わせて更新する。

use polyisa_engine::interp::InterpBackend;
use polyisa_sem::{Backend, F64 as FW64, W64};
use std::hint::black_box;
use std::time::Instant;

const ITERS: u64 = 200_000;

#[test]
fn bench_generic_vs_direct() {
    // 直接の u64 加算。
    let t0 = Instant::now();
    let mut acc = 0u64;
    for i in 0..ITERS {
        acc = black_box(acc.wrapping_add(black_box(i)));
    }
    let direct = t0.elapsed();
    black_box(acc);

    // バックエンド経由の加算。
    let mut b = InterpBackend::new(8);
    let t0 = Instant::now();
    let mut acc = 0u64;
    for i in 0..ITERS {
        acc = b.add::<W64>(black_box(acc), black_box(i));
        black_box(acc);
    }
    let generic = t0.elapsed();
    black_box(acc);

    // 浮動小数点加算（generic のみ。softfloat 委譲の費用の目安）。
    let mut b = InterpBackend::new(8);
    let t0 = Instant::now();
    let mut acc = f64::from_bits(0x3FF0_0000_0000_0000);
    for _ in 0..ITERS {
        let x: u64 = b.add::<FW64>(
            black_box(f64::to_bits(acc)),
            black_box(0x3FF0_0000_0000_0000),
        );
        acc = f64::from_bits(black_box(x));
        black_box(acc);
    }
    let fadd = t0.elapsed();

    eprintln!(
        "bench generic_vs_direct: iters={ITERS} direct={direct:?} generic={generic:?} fadd={fadd:?}"
    );
    // 記録用であり、合否には使わない。10%超の判定は結果の記録を見て行う。
}
