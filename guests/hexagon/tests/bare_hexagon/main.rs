// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hexagon 実行ループおよび命令セットの結合テストである（HX2〜HX9）。
//!
//! CpuState・パケット構成・ステップ実行・ALU/ベクトル意味論・
//! メモリ/memop/.new ストア・分岐/フレーム・ハードウェアループ・HVX をサブモジュールで検証する。
//! 出典は SPEC-HEXAGON-PRM V79（80-N2040-60 Rev AB）である。
//! Ref: SPEC-HEXAGON-PRM (V79).

mod alu_vector_sem;
mod branch_frame_sys;
mod hardware_loop;
mod harness;
mod hvx;
mod memory_new_store;
mod packet_exec;
mod state_and_packet;
