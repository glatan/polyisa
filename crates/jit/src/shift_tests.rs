// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 可変シフト命令の機械語生成テストである。

use super::*;
use crate::chain::call_block;
use polyisa_ir::IrBackend;
use polyisa_sem::{Backend, StateRef, W32, W64};

/// variable shift の codegen 検証。count を state から読む
/// （定数だと畳まれるため）。data >> count / << count を計算し、
/// IR 解釈と生成コードで比較する。
fn rec_shift(w32: bool, op: u8) -> polyisa_ir::Recorded {
    fn prog<B: Backend>(b: &mut B, w32: bool, op: u8) -> Result<(), B::Exit> {
        if w32 {
            let x64 = b.get(StateRef::<W64>::from_offset(0));
            let x = b.trunc::<W64, W32>(x64);
            let c64 = b.get(StateRef::<W64>::from_offset(8));
            let c = b.trunc::<W64, W32>(c64);
            let v = match op {
                0 => b.shl::<W32>(x, c),
                1 => b.shr_l::<W32>(x, c),
                _ => b.shr_a::<W32>(x, c),
            };
            let v64 = b.zext::<W32, W64>(v);
            b.set(StateRef::<W64>::from_offset(16), v64);
        } else {
            let x = b.get(StateRef::<W64>::from_offset(0));
            let c = b.get(StateRef::<W64>::from_offset(8));
            let v = match op {
                0 => b.shl::<W64>(x, c),
                1 => b.shr_l::<W64>(x, c),
                _ => b.shr_a::<W64>(x, c),
            };
            b.set(StateRef::<W64>::from_offset(16), v);
        }
        Ok(())
    }
    let mut irb = IrBackend::new();
    irb.cur_pc = 0x100;
    irb.cur_next = 0x104;
    if let Err(e) = prog(&mut irb, w32, op) {
        irb.abort(e);
    }
    polyisa_ir::optimize(&mut irb.ir);
    polyisa_ir::Recorded {
        entry: 0x100,
        fall: 0x104,
        ir: irb.ir,
        insns: 1,
    }
}

fn run_case(w32: bool, op: u8, data: u64, count: u64) {
    let rec = rec_shift(w32, op);
    let mut want = InterpBackend::new(64);
    want.set(StateRef::<W64>::from_offset(0), data);
    want.set(StateRef::<W64>::from_offset(8), count);
    polyisa_ir::exec(&rec.ir, &mut want, rec.fall);
    let c = backend::compile_opts(&rec, false).expect("コンパイルできる");
    let mut got = InterpBackend::new(64);
    got.set(StateRef::<W64>::from_offset(0), data);
    got.set(StateRef::<W64>::from_offset(8), count);
    call_block(&mut got, &c, &mut None);
    let wv = want.get(StateRef::<W64>::from_offset(16));
    let gv = got.get(StateRef::<W64>::from_offset(16));
    assert_eq!(
        wv, gv,
        "w32={w32} op={op} data={data:#x} count={count}: ir={wv:#x} mc={gv:#x}"
    );
}

#[test]
fn shift_codegen_matches_ir() {
    let datas = [
        1u64,
        0x8000_0000_0000_0000,
        0xdead_beef_1234_5678,
        0xffff_ffff,
        0x1_0000_0000,
    ];
    for w32 in [true, false] {
        for op in 0..3u8 {
            for &data in &datas {
                for count in 0..70u64 {
                    run_case(w32, op, data, count);
                }
            }
        }
    }
}
