// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PDP-11 のオペランド指定子の実効評価と読み書きである。

use polyisa_engine::interp::{InterpBackend, InterpExit};
use polyisa_sem::Backend as _;

use crate::specifier::{self, Ea, Fetched, Legality, Spec, Width};
use crate::{
    EA_FAULT_REG_KEEP, EaFaultRegParam, JMP_REG_TRAP_VEC004, JmpRegTrapParam, OPR_SAME_REG_INC,
    OprSameRegParam, PC_STORED_PC2, PcStoredParam, mmu, reg,
};

use super::state::{
    fault, get16, load_b, load_w, load_w_as, r_get, r_set, set16, store_b, store_w, tv, wb_old_ref,
    wb_reg_ref,
};

/// 指定子評価の結果。`Reg` はレジスタ直接、`Mem` はオペランドの
/// 実効アドレス（間接形の指し先語は読み解き済み）、`Imm` は即値語
/// の値と位置（書き込み側の決定的な振る舞いと `jmp #x` の実効
/// アドレスに使う）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Loc {
    /// モード 0: レジスタ直接。
    Reg(u8),
    /// オペランドのバイトアドレス。
    Mem(u16),
    /// 即値語（モード 2 の PC 形）。`addr` は即値語の位置。
    Imm {
        /// 即値語そのもの（byte オペランドは下位バイトを使う）。
        v: u16,
        /// 即値語のアドレス。
        addr: u16,
    },
}

/// オペランド `i` の拡張語のアドレス（拡張語を持たない指定子では
/// 未使用。`Index` で r=PC の相対基準 `ext_addr + 2` に使う）。
fn ext_addr(f: &Fetched, pc0: u16, i: usize) -> u16 {
    let mut a = pc0.wrapping_add(2);
    for s in &f.ops[..i] {
        if matches!(
            s,
            Spec::Imm(_) | Spec::Abs(_) | Spec::Index { .. } | Spec::IndexDef { .. }
        ) {
            a = a.wrapping_add(2);
        }
    }
    a
}

/// オペランド `i` を評価して読み書き先を返す。オート増減の書き戻し
/// と間接形の指し先語の読み出しはここで起きる。アクセス型に合わ
/// ない指定子（A アクセスのモード 0）は `jmp_reg_trap` パラメータ
/// のベクタに fault。UNPREDICTABLE は受理し、自然な評価に従う。
// Ref: SPEC-PDP11-ARCH83（第4章・付録 B 項目 5）.
pub fn eval_op(b: &mut InterpBackend, f: &Fetched, pc0: u16, i: usize) -> Result<Loc, InterpExit> {
    let ty = specifier::insn_ops(f.insn)[i];
    let spec = &f.ops[i];
    if specifier::legality(spec, ty.acc) == Legality::Illegal {
        let vec = if b.param::<JmpRegTrapParam>() == JMP_REG_TRAP_VEC004 {
            tv::BUS
        } else {
            tv::ILL
        };
        return Err(fault(vec));
    }
    // OPR %R,(R)+ / OPR %R,@(R)+（ソースと宛先が同じレジスタ）で
    // R を +2 してからソースとして読むモデル —— 宛先のオート増が
    // もう一度掛かるので R は計 +4 進む（付録 B 項目 1・2 の
    // inc 側）。読み出しは eval 済みの Loc::Reg 経由で起きるので
    // ここで進める。
    if i == 0
        && f.ops.len() == 2
        && b.param::<OprSameRegParam>() == OPR_SAME_REG_INC
        && let (Spec::Reg(r), Spec::AutoInc(d) | Spec::AutoIncDef(d)) = (&f.ops[0], &f.ops[1])
        && r == d
    {
        let v = r_get(b, *r);
        mmu::reg_wb(b, *r, v.wrapping_add(2), v);
    }
    eval_op_w(b, f, pc0, i, ty.width)
}

/// `eval_op` の幅指定版。FP11 オペランドは幅が FPS の FD/FL で
/// 決まる（指定子シグネチャはアクセス種別しか持てない）ので、
/// 呼び出し側が解決した幅を渡す。適合検査は行わず、オート増減
/// のステップは `w` に従う。
pub(super) fn eval_op_w(
    b: &mut InterpBackend,
    f: &Fetched,
    pc0: u16,
    i: usize,
    w: Width,
) -> Result<Loc, InterpExit> {
    let spec = &f.ops[i];
    let ea = ext_addr(f, pc0, i);
    let regs: [u16; 8] = core::array::from_fn(|j| r_get(b, j as u8));
    let (ea_v, wb) = specifier::eval(spec, w, ea, &regs);
    // 直近のオート増減書き戻し控えを捨ててから今回分を記録する
    // （keep モデルだけ意味を持つ —— 付録 B 項目 29・30）。
    set16(b, wb_reg_ref(), 0o177777);
    if let Some((n, v)) = wb {
        mmu::reg_wb(b, n, v, regs[usize::from(n)]);
        if b.param::<EaFaultRegParam>() == EA_FAULT_REG_KEEP {
            set16(b, wb_reg_ref(), u16::from(n));
            set16(b, wb_old_ref(), regs[usize::from(n)]);
        }
    }
    Ok(match (ea_v, spec) {
        (Ea::Reg(n), _) => Loc::Reg(n),
        (Ea::Imm(v), _) => Loc::Imm { v, addr: ea },
        // 間接形の EA は指し先語のアドレス — その語（ワード）を
        // 読んでオペランドアドレスにする。空間選択は simh の
        // GeteaW の規則（ARCH83 第9章の deferred アクセス規則）:
        // 増減間接（@(R)+/@-(R)）は r=PC のときだけ I 空間
        // （拡張語に相当）・他は D 空間、変位間接（@x(R)）は r に
        // 関わらず D 空間。分離 I/D の Unix はこの区別に依存する
        // —— `tst @disp(PC)` 型の大域ポインタ参照は @x(PC) で
        // D 空間側の変数語を辿る。
        (Ea::Addr(a), Spec::AutoIncDef(n) | Spec::AutoDecDef(n)) => {
            let mode = mmu::cur_mode(b);
            let sp = if *n == reg::PC as u8 {
                mmu::Space::I
            } else {
                mmu::Space::D
            };
            match load_w_as(b, a, mode, sp) {
                Ok(v) => Loc::Mem(v),
                Err(e) => {
                    wb_rollback(b);
                    return Err(e);
                }
            }
        }
        (Ea::Addr(a), Spec::IndexDef { .. }) => {
            let mode = mmu::cur_mode(b);
            match load_w_as(b, a, mode, mmu::Space::D) {
                Ok(v) => Loc::Mem(v),
                Err(e) => {
                    wb_rollback(b);
                    return Err(e);
                }
            }
        }
        (Ea::Addr(a), _) => Loc::Mem(a),
    })
}

/// オペランドアクセスが fault したとき、控えのあるオート増減
/// 書き戻しを元値へ戻す（`ea_fault_reg`=keep モデルのみ控えが
/// ある —— 付録 B 項目 29・30「register is NOT incremented」側）。
fn wb_rollback(b: &mut InterpBackend) {
    let n = get16(b, wb_reg_ref());
    if n != 0o177777 {
        r_set(b, n as u8, get16(b, wb_old_ref()));
        set16(b, wb_reg_ref(), 0o177777);
        mmu::wb_rolled_back(b);
    }
}

/// オペランドの読み出し（.r/.m）。byte はレジスタの下位バイト。
/// r7 をモード 0 で読むときは `pc_stored` パラメータ —— pc2 の
/// モデルは OPR+2（実行中の r7=命令終端から 2 戻る）を読む
/// （付録 B 項目 3）。メモリアクセスの失敗は `wb_rollback`。
pub fn read(b: &mut InterpBackend, loc: &Loc, w: Width) -> Result<u16, InterpExit> {
    Ok(match (*loc, w) {
        (Loc::Reg(n), Width::B) => r_get(b, n) & 0xff,
        (Loc::Reg(n), _) => {
            let v = r_get(b, n);
            if n == reg::PC as u8 && b.param::<PcStoredParam>() == PC_STORED_PC2 {
                v.wrapping_sub(2)
            } else {
                v
            }
        }
        (Loc::Mem(a), Width::B) => u16::from(load_b(b, a).inspect_err(|_| wb_rollback(b))?),
        (Loc::Mem(a), _) => load_w(b, a).inspect_err(|_| wb_rollback(b))?,
        (Loc::Imm { v, .. }, Width::B) => v & 0xff,
        (Loc::Imm { v, .. }, _) => v,
    })
}

/// オペランドへの書き込み（.w/.m）。byte→レジスタは符号拡張
/// （モード 0 の書き込み規則）。即値への書き込みは建築上
/// UNPREDICTABLE — 即値語の位置への書き込みとして決定的に
/// 振る舞う（VAX の Loc::Val と同じ選択）。メモリアクセスの
/// 失敗は `wb_rollback`。
// Ref: SPEC-PDP11-ARCH83（第5章）.
pub fn write(b: &mut InterpBackend, loc: &Loc, w: Width, v: u16) -> Result<(), InterpExit> {
    match (*loc, w) {
        (Loc::Reg(n), Width::B) => r_set(b, n, v as u8 as i8 as u16),
        (Loc::Reg(n), _) => r_set(b, n, v),
        (Loc::Mem(a), Width::B) => store_b(b, a, v as u8).inspect_err(|_| wb_rollback(b))?,
        (Loc::Mem(a), _) => store_w(b, a, v).inspect_err(|_| wb_rollback(b))?,
        (Loc::Imm { addr, .. }, Width::B) => {
            store_b(b, addr, v as u8).inspect_err(|_| wb_rollback(b))?
        }
        (Loc::Imm { addr, .. }, _) => store_w(b, addr, v).inspect_err(|_| wb_rollback(b))?,
    }
    Ok(())
}

/// .a オペランドの実効アドレス（jmp/jsr。間接形は指し先語の値）。
#[must_use]
pub fn loc_addr(loc: &Loc) -> u16 {
    match *loc {
        Loc::Mem(a) => a,
        // `jmp #x` の実効アドレスは即値語の位置そのもの。
        Loc::Imm { addr, .. } => addr,
        Loc::Reg(_) => unreachable!("モード 0 の A アクセスは eval_op が弾く"),
    }
}
