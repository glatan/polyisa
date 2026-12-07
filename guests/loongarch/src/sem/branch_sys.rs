// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! LoongArch の分岐・トラップ・カウンタ・CSR・特権制御命令である。

use polyisa_sem::{Backend, Cmp, ExceptionKind, W32, W64};

use crate::{Insn, csr};

use super::state::{
    TRAP_BND, TRAP_BRK_BASE, TRAP_DBG_BASE, TRAP_SYS, cnt_ref, cpucfg_array, csr_array, fcc_ref, k,
    offs_n, raise, rget, rset, sext_w,
};

/// CSR 読み出し。idx >= 512 の未割当て番号は 0 を返す
/// （配列近似。）。
fn csr_load<B: Backend>(b: &mut B, idx: u64) -> B::V<W64> {
    let i64v = k(b, idx);
    let idx32 = b.trunc::<W64, W32>(i64v);
    let lim = b.konst::<W32>(512);
    let over = b.cmp::<W32>(Cmp::GeU, idx32, lim);
    // idx >= 512 でも配列内を読むために下位 9 ビットに折る。
    let mask = b.konst::<W32>(0x1ff);
    let safe = b.and(idx32, mask);
    let raw = b.get_indexed(csr_array(), safe);
    let zero = k(b, 0);
    b.select::<W64>(over, zero, raw)
}

/// CSR 書き込み。idx >= 512 の未割当て番号は捨てる
/// （配列近似。）。
fn csr_store<B: Backend>(b: &mut B, idx: u64, v: B::V<W64>) -> Result<(), B::Exit> {
    let i64v = k(b, idx);
    let idx32 = b.trunc::<W64, W32>(i64v);
    let lim = b.konst::<W32>(512);
    let ok = b.cmp::<W32>(Cmp::LtU, idx32, lim);
    b.if_then(ok, |b| {
        b.set_indexed(csr_array(), idx32, v);
        Ok(())
    })
}

/// 分岐・トラップ・バリア・カウンタ・CSR・特権命令を実行する。
/// 処理したら `Ok(true)` を返す。
pub(super) fn try_exec_branch_sys<B: Backend>(
    b: &mut B,
    insn: Insn,
    ops: &[u64],
    pc: u64,
) -> Result<bool, B::Exit> {
    match insn {
        // ---- 基本分岐（LA7 で残りを足す）----
        Insn::B | Insn::Bl => {
            // ops[0] は offs26 を <<2 済み（幅28の符号付き）。
            let t = pc.wrapping_add(offs_n(ops[0], 26, true) as u64);
            if insn == Insn::Bl {
                let lr = k(b, pc.wrapping_add(4));
                rset(b, 1, lr);
            }
            let tv = k(b, t);
            b.jump(tv);
        }
        Insn::Jirl => {
            // rd = pc+4、pc = rj + sext(offs16 << 2)。
            let base = rget(b, ops[1]);
            let d = k(b, offs_n(ops[2], 16, false) as u64);
            let t = b.add(base, d);
            let ra = k(b, pc.wrapping_add(4));
            rset(b, ops[0], ra);
            b.jump(t);
        }
        // ---- 条件分岐（LA7）----
        // Ref: SPEC-LOONGARCH-RM §2.2.4.1.
        Insn::Beq | Insn::Bne | Insn::Blt | Insn::Bge | Insn::Bltu | Insn::Bgeu => {
            // ops = [rj, rd, offs16]。ターゲットは pc + sext(offs << 2)。
            let x = rget(b, ops[0]);
            let y = rget(b, ops[1]);
            let cond = match insn {
                Insn::Beq => Cmp::Eq,
                Insn::Bne => Cmp::Ne,
                Insn::Blt => Cmp::LtS,
                Insn::Bge => Cmp::GeS,
                Insn::Bltu => Cmp::LtU,
                _ => Cmp::GeU,
            };
            let c = b.cmp::<W64>(cond, x, y);
            let t = pc.wrapping_add(offs_n(ops[2], 16, false) as u64);
            b.branch(c, t);
        }
        Insn::Beqz | Insn::Bnez => {
            // ops = [rj, offs21]。ターゲットは pc + sext(offs21 << 2)。
            let x = rget(b, ops[0]);
            let zero = k(b, 0);
            let cond = if insn == Insn::Beqz { Cmp::Eq } else { Cmp::Ne };
            let c = b.cmp::<W64>(cond, x, zero);
            let t = pc.wrapping_add(offs_n(ops[1], 21, true) as u64);
            b.branch(c, t);
        }
        Insn::Bceqz | Insn::Bcnez => {
            // ops = [cj, offs21]。FCC[cj] が条件。
            // Ref: SPEC-LOONGARCH-RM §3.4.7.
            let fcc = b.get(fcc_ref());
            let sh = k(b, ops[0]);
            let bit0 = b.shr_l::<W64>(fcc, sh);
            let one = k(b, 1);
            let bit = b.and(bit0, one);
            let zero = k(b, 0);
            let cond = if insn == Insn::Bceqz {
                Cmp::Eq
            } else {
                Cmp::Ne
            };
            let c = b.cmp::<W64>(cond, bit, zero);
            let t = pc.wrapping_add(offs_n(ops[1], 21, true) as u64);
            b.branch(c, t);
        }
        Insn::AsrtleD | Insn::AsrtgtD => {
            // ops = [rj, rk]。asrtle: rj > rk で BCE、asrtgt: rj <= rk で BCE。
            // Ref: SPEC-LOONGARCH-RM §2.2.10.3.
            let a = rget(b, ops[0]);
            let lim = rget(b, ops[1]);
            let c = if insn == Insn::AsrtleD {
                b.cmp::<W64>(Cmp::GtS, a, lim)
            } else {
                b.cmp::<W64>(Cmp::LeS, a, lim)
            };
            b.if_then(c, |b| Err(raise::<B>(b, ExceptionKind::Trap, TRAP_BND)))?;
        }
        // ---- 例外・バリア ----
        Insn::Syscall => {
            // OS パーソナリティが拾う。code = TRAP_SYS | code15。
            return Err(raise::<B>(b, ExceptionKind::Trap, TRAP_SYS | ops[0]));
        }
        Insn::Break => {
            return Err(raise::<B>(b, ExceptionKind::Break, TRAP_BRK_BASE | ops[0]));
        }
        Insn::Dbar | Insn::Ibar => {
            // シングルスレッド模型ではフェンスは no-op。
            // マルチスレッドの順序付けは未対応。
        }
        // ---- カウンタ ----
        // rd ← StableCounter、rj ← Counter ID。Counter ID は
        // モデルしないため 0 を返す。
        // Ref: SPEC-LOONGARCH-RM §2.2.10.4.
        Insn::RdtimelW => {
            let c = b.get(cnt_ref());
            let v = sext_w(b, c);
            rset(b, ops[0], v);
            let zero = k(b, 0);
            rset(b, ops[1], zero);
        }
        Insn::RdtimehW => {
            let c = b.get(cnt_ref());
            let n = k(b, 32);
            let v0 = b.shr_l::<W64>(c, n);
            let v = sext_w(b, v0);
            rset(b, ops[0], v);
            let zero = k(b, 0);
            rset(b, ops[1], zero);
        }
        Insn::RdtimeD => {
            let v = b.get(cnt_ref());
            rset(b, ops[0], v);
            let zero = k(b, 0);
            rset(b, ops[1], zero);
        }
        Insn::Cpucfg => {
            // cpucfg[ rj ] を rd へ。未設定語は 0 を返す。
            // Ref: SPEC-LOONGARCH-RM §2.2.10.2.
            let idx = rget(b, ops[1]);
            let idx32 = b.trunc::<W64, W32>(idx);
            let lim = b.konst::<W32>(0x20);
            let over = b.cmp::<W32>(Cmp::GeU, idx32, lim);
            let raw = b.get_indexed(cpucfg_array(), idx32);
            let zero = b.konst::<W32>(0);
            let v = b.select::<W32>(over, zero, raw);
            let v64 = b.zext::<W32, W64>(v);
            rset(b, ops[0], v64);
        }
        // ---- CSR 読み書き（LA8）----
        // csr[ idx ] は 512 エントリの配列近似。idx >= 512 の
        // 未割当て番号は読み 0・書き捨て。特権レベルの検査は
        // しない。
        // Ref: SPEC-LOONGARCH-RM §4.1.7.
        Insn::Csrrd => {
            // ops = [rd, rj(=0), csr14]。
            let v = csr_load::<B>(b, ops[2]);
            rset(b, ops[0], v);
        }
        Insn::Csrwr => {
            // ops = [rd, rj(=1), csr14]。CSR ← rd 旧値、rd ← CSR 旧値。
            let old = csr_load::<B>(b, ops[2]);
            let nv = rget(b, ops[0]);
            csr_store(b, ops[2], nv)?;
            rset(b, ops[0], old);
        }
        Insn::Csrxchg => {
            // ops = [rd, rj, csr14]。rj を書きマスクに使い、
            // CSR = (CSR & ~mask) | (rd & mask)、rd ← CSR 旧値。
            let old = csr_load::<B>(b, ops[2]);
            let mask = rget(b, ops[1]);
            let rd = rget(b, ops[0]);
            let nmask = b.not(mask);
            let keep = b.and(old, nmask);
            let put = b.and(rd, mask);
            let nv = b.or(keep, put);
            csr_store(b, ops[2], nv)?;
            rset(b, ops[0], old);
        }
        Insn::Ertn => {
            // pc ← CSR.ERA、CRMD[2:0]（PLV・IE）← PRMD[2:0]
            // （PPLV・PIE）。割込・ネストの配送はモデルしない。
            // Ref: SPEC-LOONGARCH-RM §4.1.7.
            let idx = k(b, csr::ERA as u64);
            let idx32 = b.trunc::<W64, W32>(idx);
            let era = b.get_indexed(csr_array(), idx32);
            let pidx = k(b, csr::PRMD as u64);
            let pidx32 = b.trunc::<W64, W32>(pidx);
            let prmd = b.get_indexed(csr_array(), pidx32);
            let cidx = k(b, csr::CRMD as u64);
            let cidx32 = b.trunc::<W64, W32>(cidx);
            let crmd = b.get_indexed(csr_array(), cidx32);
            let mask7 = k(b, !7u64);
            let keep = b.and(crmd, mask7);
            let bits = k(b, 7);
            let low = b.and(prmd, bits);
            let ncrmd = b.or(keep, low);
            b.set_indexed(csr_array(), cidx32, ncrmd);
            b.jump(era);
        }
        // ---- 特権・システム近似（LA8）----
        // MMU/TLB・キャッシュ・IOCSR・省電力をモデルしないため、
        // TLB 操作・CACOP・IOCSR・IDLE・INVTLB・LDDIR/LDPTE は
        // 表層のみの no-op 近似。
        Insn::Tlbclr
        | Insn::Tlbfill
        | Insn::Tlbflush
        | Insn::Tlbrd
        | Insn::Tlbsrch
        | Insn::Tlbwr
        | Insn::Invtlb
        | Insn::Cacop
        | Insn::Ldpte => {}
        Insn::Idle => {
            // 割込待ち。単一スレッド・割込なしの模型では
            // 直ちに復帰する no-op。
        }
        Insn::Lddir => {
            // ページテーブル走査は MMU 未モデルのため rd ← 0。
            let zero = k(b, 0);
            rset(b, ops[0], zero);
        }
        Insn::IocsrrdB | Insn::IocsrrdH | Insn::IocsrrdW | Insn::IocsrrdD => {
            // IOCSR 空間はモデルしないので 0 を返す。
            let zero = k(b, 0);
            rset(b, ops[0], zero);
        }
        Insn::IocsrwrB | Insn::IocsrwrH | Insn::IocsrwrW | Insn::IocsrwrD => {}
        Insn::Dbcl => {
            // デバッグ例外入口。デバッグモードを持たないため
            // 例外として発火させ、code = TRAP_DBG_BASE | code15。
            return Err(raise::<B>(b, ExceptionKind::Trap, TRAP_DBG_BASE | ops[0]));
        }
        _ => return Ok(false),
    }
    Ok(true)
}
