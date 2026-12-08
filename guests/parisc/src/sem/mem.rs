// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! PA-RISC の整数・浮動小数点ロード/ストア命令である。

use polyisa_sem::{Backend, ExceptionKind, W8, W16, W32, W64};

use super::super::Insn;
use super::fp::fpsr_t_clear;
use super::state::{
    ATOMIC_RW, DATA_READ, DATA_WRITE, Fpr, Gr, TRAP_ILL, add_n, and_n, bnot, expand_12a, expand_16,
    fpr_get_w, fpr_set_w, im5, k, ma_to_m, neg_to_m, pos_to_m, raise, shl_n, shr_n,
};

// ----------------------------------------------------------------
// ロード・ストアの共通処理（form_gva + do_load_32 等）
// ----------------------------------------------------------------

/// EA 計算＋ベース更新。`m`: 0=なし、+1=事後（EA=base）、-1=事前
/// （EA=base+ofs）。返り値は (EA, 新 base)。
fn gva<B: Backend>(b: &mut B, rb: u64, rx: B::V<W64>, disp: u64, m: i64) -> (B::V<W64>, B::V<W64>) {
    let base = Gr(rb as u8).get(b);
    let ofs = b.add(base, rx);
    let ofs = add_n(b, ofs, disp);
    let ea = if m <= 0 { ofs } else { base };
    (ea, ofs)
}

/// オフセット形式のロード（disp16 + m）。`size`: 0/1/2/3。
fn load_off<B: Backend>(
    b: &mut B,
    t: u64,
    rb: u64,
    disp: u64,
    m: i64,
    size: u64,
) -> Result<(), B::Exit> {
    let zero = k(b, 0);
    let (ea, new_base) = gva(b, rb, zero, disp, m);
    // ロード値は局所に受けてから書き戻す。spec の Operation は
    // 基底更新（switch 内の `GR[b] ← GR[b] + dx`）を先に行い
    // `GR[t] ← mem_load(...)` を後に書くので、完了時の結果は
    // b == t でもロード値が勝つ（SPEC-PARISC-11 §5-34/§5-42
    // 「If base register modification is specified and b = t,
    // the value loaded is the aligned word」、SPEC-PARISC-20
    // §7-87）。例外が起きた場合はどちらの GR も更新しない
    // （ロードの前に書き戻しをしない）ので、フォルト後の再実行
    // で基底が二重に更新されることはない。
    let v: B::V<W64> = match size {
        0 => {
            let v: B::V<W8> = b.load(ea, DATA_READ)?;
            b.zext::<W8, W64>(v)
        }
        1 => {
            let v: B::V<W16> = b.load(ea, DATA_READ)?;
            b.zext::<W16, W64>(v)
        }
        2 => {
            let v: B::V<W32> = b.load(ea, DATA_READ)?;
            b.zext::<W32, W64>(v)
        }
        _ => b.load(ea, DATA_READ)?,
    };
    if m != 0 {
        Gr(rb as u8).set(b, new_base);
    }
    Gr(t as u8).set(b, v);
    Ok(())
}

/// オフセット形式のストア。
fn store_off<B: Backend>(
    b: &mut B,
    r: u64,
    rb: u64,
    disp: u64,
    m: i64,
    size: u64,
) -> Result<(), B::Exit> {
    let zero = k(b, 0);
    let (ea, new_base) = gva(b, rb, zero, disp, m);
    let v = Gr(r as u8).get(b);
    match size {
        0 => {
            let t = b.trunc::<W64, W8>(v);
            b.store(ea, t, DATA_WRITE)?;
        }
        1 => {
            let t = b.trunc::<W64, W16>(v);
            b.store(ea, t, DATA_WRITE)?;
        }
        2 => {
            let t = b.trunc::<W64, W32>(v);
            b.store(ea, t, DATA_WRITE)?;
        }
        _ => b.store(ea, v, DATA_WRITE)?,
    }
    if m != 0 {
        Gr(rb as u8).set(b, new_base);
    }
    Ok(())
}

/// 整数・FP ロード/ストア命令の実行。
pub(super) fn exec_mem<B: Backend>(
    b: &mut B,
    insn: Insn,
    ops: &[u64],
    word: u32,
) -> Result<(), B::Exit> {
    match insn {
        // ---- オフセット形式 load/store ----
        Insn::Ldb | Insn::Ldh | Insn::Ldw => {
            let size = match insn {
                Insn::Ldb => 0,
                Insn::Ldh => 1,
                _ => 2,
            };
            load_off(b, ops[1], ops[0], expand_16(ops[2]), 0, size)?;
        }
        Insn::Ldd => {
            // Format 3（SPEC-PARISC-20 §LDD）:
            //   `14 b t s im10a m a 0 i`
            //   bits15-14=s、bits13-4=im10a、bit3=m、bit2=a、
            //   bit0=i（変位の符号）。dx =
            //   sign_ext(assemble_16a(s,cat(im10a,0),i),16) で、
            //   PSW.W=0 では `符号(i) ++ im10a << 3` の 16 ビット。
            //   modify 完語は m(bit3)<<1|a(bit2) の生値を
            //   ma_to_m に渡す（a=0 事後、a=1 事前）。
            let w = u64::from(word);
            let i = w & 1;
            let im10a = (w >> 4) & 0x3ff;
            let d16 = (((-(i as i64)) as u64) << 13 | (im10a << 3)) as u16 as i16 as i64;
            let m = ma_to_m((w >> 2) & 3);
            load_off(b, ops[1], ops[0], d16 as u64, m, 3)?;
        }
        Insn::Ldwm => {
            load_off(
                b,
                ops[1],
                ops[0],
                expand_16(ops[2]),
                neg_to_m(ops[2] & 1),
                2,
            )?;
        }
        Insn::Ldwm2 => {
            load_off(
                b,
                ops[1],
                ops[0],
                expand_12a(u64::from(word)),
                pos_to_m(u64::from(word) & 1),
                2,
            )?;
        }
        Insn::Stb | Insn::Sth | Insn::Stw => {
            let size = match insn {
                Insn::Stb => 0,
                Insn::Sth => 1,
                _ => 2,
            };
            store_off(b, ops[1], ops[0], expand_16(ops[2]), 0, size)?;
        }
        Insn::Std => {
            // Format 3（SPEC-PARISC-20 §STD）: LDD と同じ
            // `1C b r s im10a m a 0 i` レイアウト。
            let w = u64::from(word);
            let i = w & 1;
            let im10a = (w >> 4) & 0x3ff;
            let d16 = (((-(i as i64)) as u64) << 13 | (im10a << 3)) as u16 as i16 as i64;
            let m = ma_to_m((w >> 2) & 3);
            store_off(b, ops[1], ops[0], d16 as u64, m, 3)?;
        }
        Insn::Stwm => {
            store_off(
                b,
                ops[1],
                ops[0],
                expand_16(ops[2]),
                neg_to_m(ops[2] & 1),
                2,
            )?;
        }
        Insn::Stwm2 => {
            store_off(
                b,
                ops[1],
                ops[0],
                expand_12a(u64::from(word)),
                pos_to_m(u64::from(word) & 1),
                2,
            )?;
        }
        // ---- im5 / index 形式 ----
        Insn::Ldi | Insn::LdiD | Insn::Ldcw | Insn::Ldcd | Insn::Ldaw | Insn::Ldda => {
            // ldi(,d): ops = [b, im5f, sp, size, ma, t]。
            // ldcw/ldcd/ldaw/ldda: ops = [b, im5f, sp, ma, t]。
            let is_ldi = matches!(insn, Insn::Ldi | Insn::LdiD);
            let is_atomic = matches!(insn, Insn::Ldcw | Insn::Ldcd);
            let (size, m, t) = if is_ldi {
                (ops[3], ma_to_m(ops[4]), ops[5])
            } else {
                // ldcw/ldaw = 32 ビット、ldcd/ldda = 64 ビット。
                (
                    if matches!(insn, Insn::Ldcd | Insn::Ldda) {
                        3
                    } else {
                        2
                    },
                    ma_to_m(ops[3]),
                    ops[4],
                )
            };
            let disp = im5(ops[1]);
            let zero = k(b, 0);
            let (ea, new_base) = gva(b, ops[0], zero, disp, m);
            // ロード値は局所に受け、基底更新の書き戻し→GR[t] 書込の
            // 順にする（spec の Operation と同じ順序）。b == t では
            // ロード値が勝つ（SPEC-PARISC-11 §5-42/§5-45/§5-46,
            // SPEC-PARISC-20 §7-78/§7-87）。
            let v: B::V<W64> = if !is_atomic {
                // ldaw/ldda は絶対番地（phys_mem_load）かつ特権
                // 命令で、通常の ldw/ldd との差は「保護を検査しない
                // 物理アクセス」と特権制限だけ。本モデルは特権遷移を
                // 持たず空間/保護の区別がないので、Level 0 記述
                // （"Except for the privilege level restriction,
                // this instruction functions identically to LOAD
                // WORD SHORT"）に従い通常ロードに畳む。staw も同じ
                // 扱いで既に実装済み。
                // Ref: SPEC-PARISC-11 §5-45/§5-39 Level 0 注記,
                // SPEC-PARISC-20 §7-78/§7-87.
                match size {
                    0 => {
                        let v: B::V<W8> = b.load(ea, DATA_READ)?;
                        b.zext::<W8, W64>(v)
                    }
                    1 => {
                        let v: B::V<W16> = b.load(ea, DATA_READ)?;
                        b.zext::<W16, W64>(v)
                    }
                    2 => {
                        let v: B::V<W32> = b.load(ea, DATA_READ)?;
                        b.zext::<W32, W64>(v)
                    }
                    _ => b.load(ea, DATA_READ)?,
                }
            } else {
                // ldcw/ldcd: ロードと 0 クリアは不可分（SPEC-PARISC-11
                // §LDCW）。interp の予約機構（load_reserved /
                // store_conditional）で実現する。これは単一スレッド
                // 前提の近似で、競合で store_conditional が失敗した
                // 場合の再試行は意味論側にループを持てないため
                // 実装簡約としてトラップにする。
                // なお実効番地の 16 バイト整列要求（§LDCWX
                // "The address must be 16-byte aligned"）は検査
                // しない簡約とする。
                match size {
                    3 => {
                        let v: B::V<W64> = b.load_reserved(ea, ATOMIC_RW)?;
                        let z = k(b, 0);
                        let ok: B::B = b.store_conditional::<W64>(ea, z, ATOMIC_RW)?;
                        let nok = bnot(b, ok);
                        b.if_then(nok, |b| Err(raise::<B>(b, ExceptionKind::Trap, TRAP_ILL)))?;
                        v
                    }
                    _ => {
                        let v: B::V<W32> = b.load_reserved(ea, ATOMIC_RW)?;
                        let z = k(b, 0);
                        let z = b.trunc::<W64, W32>(z);
                        let ok: B::B = b.store_conditional::<W32>(ea, z, ATOMIC_RW)?;
                        let nok = bnot(b, ok);
                        b.if_then(nok, |b| Err(raise::<B>(b, ExceptionKind::Trap, TRAP_ILL)))?;
                        b.zext::<W32, W64>(v)
                    }
                }
            };
            if m != 0 {
                Gr(ops[0] as u8).set(b, new_base);
            }
            Gr(t as u8).set(b, v);
        }
        Insn::Ldx | Insn::LdxD | Insn::Ldcwx | Insn::Ldcdx | Insn::Ldawx | Insn::Lddax => {
            // ops = [b, x, sp, scale(u), m, t]。index 形式の completer
            // は u(,s 事前スケール)と m(,m 事後更新)の 2 桁:
            //   u=0,m=0 → EA = b + x
            //   u=1,m=0 → EA = b + (x << shift)
            //   u=0,m=1 → EA = b、書戻し b += x
            //   u=1,m=1 → EA = b、書戻し b += (x << shift)
            // m=1 は常に EA=base の事後更新で、ディスプレースメント
            // 系の ,ma/,mb とは規則が違う（SPEC-PARISC-11 §LDCWX
            // Operation, SPEC-PARISC-20 §LDD/LDW と表 H-3）。
            let size: u64 = match insn {
                Insn::Ldx | Insn::LdxD => (u64::from(word) >> 6) & 3,
                Insn::Ldcdx | Insn::Lddax => 3,
                _ => 2,
            };
            // ,s のシフト量はオペランド幅（b=0,h=1,w=2,d=3）が規則で、
            // ldawx は 2・lddax は 3。ldcw/ldcd は幅に関係なく 3
            // （LDCW は「index shift … shifts by three, not two」の
            // 注記）。ldawx/lddax は幅と一致するので size を使う。
            // Ref: SPEC-PARISC-11 §LDCWX/§LDWAX Operation,
            // SPEC-PARISC-20 §7-78/§7-87.
            let shift = if matches!(insn, Insn::Ldcwx | Insn::Ldcdx) {
                3
            } else {
                size
            };
            let x = Gr(ops[1] as u8).get(b);
            let x = if ops[3] != 0 { shl_n(b, x, shift) } else { x };
            let m: i64 = if ops[4] != 0 { 1 } else { 0 };
            let (ea, new_base) = gva(b, ops[0], x, 0, m);
            let t = ops[5];
            // ロード値は局所に受け、基底更新の書き戻し→GR[t] 書込の
            // 順にする（spec の Operation と同じ順序）。b == t では
            // ロード値が勝つ（SPEC-PARISC-11 §5-36/§5-39/§5-40,
            // SPEC-PARISC-20 §7-78/§7-87）。
            let v: B::V<W64> = if !matches!(insn, Insn::Ldcwx | Insn::Ldcdx) {
                // ldx/ldx_d/ldawx/lddax は通常のロード。ldawx/lddax
                // は絶対番地（phys_mem_load）かつ特権命令だが、im5
                // 形式の ldaw/ldda と同じく Level-0 記述に従い通常
                // ロードに畳む。
                // Ref: SPEC-PARISC-11 §5-39 Level 0 注記,
                // SPEC-PARISC-20 §7-87.
                match size {
                    0 => {
                        let v: B::V<W8> = b.load(ea, DATA_READ)?;
                        b.zext::<W8, W64>(v)
                    }
                    1 => {
                        let v: B::V<W16> = b.load(ea, DATA_READ)?;
                        b.zext::<W16, W64>(v)
                    }
                    3 => b.load(ea, DATA_READ)?,
                    _ => {
                        let v: B::V<W32> = b.load(ea, DATA_READ)?;
                        b.zext::<W32, W64>(v)
                    }
                }
            } else {
                // ldcwx/ldcdx: ロードと 0 クリアは不可分
                // （SPEC-PARISC-11 §LDCW）。im5 形式と同じく予約機構
                // を使う単一スレッド前提の近似。
                match size {
                    3 => {
                        let v: B::V<W64> = b.load_reserved(ea, ATOMIC_RW)?;
                        let z = k(b, 0);
                        let ok: B::B = b.store_conditional::<W64>(ea, z, ATOMIC_RW)?;
                        let nok = bnot(b, ok);
                        b.if_then(nok, |b| Err(raise::<B>(b, ExceptionKind::Trap, TRAP_ILL)))?;
                        v
                    }
                    _ => {
                        let v: B::V<W32> = b.load_reserved(ea, ATOMIC_RW)?;
                        let z = k(b, 0);
                        let z = b.trunc::<W64, W32>(z);
                        let ok: B::B = b.store_conditional::<W32>(ea, z, ATOMIC_RW)?;
                        let nok = bnot(b, ok);
                        b.if_then(nok, |b| Err(raise::<B>(b, ExceptionKind::Trap, TRAP_ILL)))?;
                        b.zext::<W32, W64>(v)
                    }
                }
            };
            if m != 0 {
                Gr(ops[0] as u8).set(b, new_base);
            }
            Gr(t as u8).set(b, v);
        }
        Insn::Sti | Insn::StiD => {
            // ops = [b, r, sp, size, ma, i5]。
            let (size, m, r) = (ops[3], ma_to_m(ops[4]), ops[1]);
            let disp = im5(ops[5]);
            let zero = k(b, 0);
            let (ea, new_base) = gva(b, ops[0], zero, disp, m);
            let v = Gr(r as u8).get(b);
            match size {
                0 => {
                    let t = b.trunc::<W64, W8>(v);
                    b.store(ea, t, DATA_WRITE)?;
                }
                1 => {
                    let t = b.trunc::<W64, W16>(v);
                    b.store(ea, t, DATA_WRITE)?;
                }
                2 => {
                    let t = b.trunc::<W64, W32>(v);
                    b.store(ea, t, DATA_WRITE)?;
                }
                _ => b.store(ea, v, DATA_WRITE)?,
            }
            if m != 0 {
                Gr(ops[0] as u8).set(b, new_base);
            }
        }
        Insn::Staw | Insn::Stda => {
            // ops = [b, r, sp, ma, i5]。staw/stda は絶対番地
            // （phys_mem_store）かつ特権命令で、通常の stw/std との
            // 差は「保護を検査しない物理アクセス」と特権制限だけ。
            // 本モデルは特権遷移を持たず空間/保護の区別がないので、
            // Level 0 記述に従い通常ストアに畳む（32 ビットの
            // atomic ordered store も単一スレッドでは単純ストア）。
            // stda は 64 ビット（PA 2.0）。
            // Ref: SPEC-PARISC-11 §5-51 Level 0 注記,
            // SPEC-PARISC-20 §7-138.
            let (m, r) = (ma_to_m(ops[3]), ops[1]);
            let disp = im5(ops[4]);
            let zero = k(b, 0);
            let (ea, new_base) = gva(b, ops[0], zero, disp, m);
            let v = Gr(r as u8).get(b);
            if insn == Insn::Stda {
                b.store(ea, v, DATA_WRITE)?;
            } else {
                let v = b.trunc::<W64, W32>(v);
                b.store(ea, v, DATA_WRITE)?;
            }
            if m != 0 {
                Gr(ops[0] as u8).set(b, new_base);
            }
        }
        // ---- STBY/STDBY（memcpy の端処理用の部分ストア）----
        Insn::Stby | Insn::Stdby => {
            // ops = [b, r, sp, a, m, disp]。a=0 は ,B（EA バイトから
            // そのワード/ダブルワードの末尾まで）、a=1 は ,E（ワード
            // 先頭から EA 直前まで）を BE 順で書く。m=1 は
            // GR[b] = (GR[b]+disp) & ~mask の更新で、B,M の EA は
            // 更新前の GR[b] そのもの。PSW.E=0（BE）側のみ実装
            // （hppa32 Linux は常に BE）。
            // Ref: SPEC-PARISC-11 §STBYS, SPEC-PARISC-20 §STDBY.
            let is_d = insn == Insn::Stdby;
            let wmask: u64 = if is_d { 7 } else { 3 };
            let base = Gr(ops[0] as u8).get(b);
            let disp = im5(ops[5]);
            let a = ops[3];
            let m = ops[4];
            // B,M（a=0,m=1）だけ EA = 更新前の GR[b]。
            let off = if a == 0 && m != 0 {
                base
            } else {
                add_n(b, base, disp)
            };
            let j = and_n(b, off, wmask);
            let a_addr = and_n(b, off, !wmask);
            let r = Gr(ops[1] as u8).get(b);
            let n: u64 = if is_d { 8 } else { 4 };
            // ,E で j=0 のとき 1 バイトも書かないが、spec は
            // アライン済みワードへの保護検査（と dirty 記録）を
            // 要求する。バイトを書かずに検査だけする手段として
            // probe を使う（未写像は検出できるが書込許可自体の
            // 判定・dirty 記録は本メモリ抽象では表せない）。
            // Ref: SPEC-PARISC-20 §7-139 STDBY.
            if a == 1 {
                let zero = k(b, 0);
                let jz = b.cmp(polyisa_sem::Cmp::Eq, j, zero);
                b.if_then(jz, |b| b.probe(a_addr, 1, DATA_WRITE))?;
            }
            // バイト k を書く条件: B は k>=j、E は k<j。
            // 部分書きなので W8 ストアを個数分だけ述語付きで並べる。
            for kk in 0..n {
                let kc = k(b, kk);
                let store_it = if a == 0 {
                    b.cmp(polyisa_sem::Cmp::GeU, kc, j)
                } else {
                    b.cmp(polyisa_sem::Cmp::LtU, kc, j)
                };
                let addr = b.add(a_addr, kc);
                let byte = shr_n(b, r, (n - 1 - kk) * 8);
                b.if_then(store_it, |b| {
                    let v = b.trunc::<W64, W8>(byte);
                    b.store(addr, v, DATA_WRITE)
                })?;
            }
            if m != 0 {
                // 更新後のベースはアライン済み。
                let nb = and_n(b, off, !wmask);
                // E,M / B,M ともに (GR[b]+disp) & ~mask。B,M は
                // off=GR[b] なので別計算。
                let nb = if a == 0 {
                    let t = add_n(b, base, disp);
                    and_n(b, t, !wmask)
                } else {
                    nb
                };
                Gr(ops[0] as u8).set(b, nb);
            }
        }
        // ---- FP load/store（ビット移動のみ。演算なし）----
        Insn::Fldwx | Insn::Fstwx | Insn::Flddx | Insn::FstdIdx => {
            // ops = [b, x, sp, u, m, t]。u(,s)はワード=<<2・
            // ダブルワード=<<3 の事前スケール。m(,m)は EA=base の
            // 事後更新（b += dx）。cc は無視。
            // Ref: SPEC-PARISC-20 §FLDW/FSTW/FLDD/FSTD Operation.
            let is_d = matches!(insn, Insn::Flddx | Insn::FstdIdx);
            let x = Gr(ops[1] as u8).get(b);
            let dx = if ops[3] != 0 {
                shl_n(b, x, if is_d { 3 } else { 2 })
            } else {
                x
            };
            let m: i64 = if ops[4] != 0 { 1 } else { 0 };
            let (ea, new_base) = gva(b, ops[0], dx, 0, m);
            let t = ops[5];
            match insn {
                Insn::Fldwx => {
                    let v: B::V<W32> = b.load(ea, DATA_READ)?;
                    let v = b.zext::<W32, W64>(v);
                    fpr_set_w(b, t, v);
                }
                Insn::Fstwx => {
                    let v = fpr_get_w(b, t);
                    let v = b.trunc::<W64, W32>(v);
                    b.store(ea, v, DATA_WRITE)?;
                }
                Insn::Flddx => {
                    let v: B::V<W64> = b.load(ea, DATA_READ)?;
                    b.set(Fpr(t as u8).state(), v);
                }
                _ => {
                    let v = b.get(Fpr(t as u8).state());
                    b.store(ea, v, DATA_WRITE)?;
                    // 倍長の fr0 ストアは完了後に Status.T ← 0
                    // （遅延トラップ武装の解除）。
                    // Ref: SPEC-PARISC-11 §6-11 (T-bit).
                    if t == 0 {
                        fpsr_t_clear(b);
                    }
                }
            }
            if m != 0 {
                Gr(ops[0] as u8).set(b, new_base);
            }
        }
        Insn::Fldwi | Insn::Fstwi | Insn::Flddi | Insn::FstdIm5 => {
            // ops = [b, im5, sp, ma, t]。ma = m(bit5)<<1|a(bit13):
            // m=1 でベース更新（a=0 事後、a=1 事前）。
            let m = ma_to_m(ops[3]);
            let disp = im5(ops[1]);
            let zero = k(b, 0);
            let (ea, new_base) = gva(b, ops[0], zero, disp, m);
            let t = ops[4];
            match insn {
                Insn::Fldwi => {
                    let v: B::V<W32> = b.load(ea, DATA_READ)?;
                    let v = b.zext::<W32, W64>(v);
                    fpr_set_w(b, t, v);
                }
                Insn::Fstwi => {
                    let v = fpr_get_w(b, t);
                    let v = b.trunc::<W64, W32>(v);
                    b.store(ea, v, DATA_WRITE)?;
                }
                Insn::Flddi => {
                    let v: B::V<W64> = b.load(ea, DATA_READ)?;
                    b.set(Fpr(t as u8).state(), v);
                }
                _ => {
                    let v = b.get(Fpr(t as u8).state());
                    b.store(ea, v, DATA_WRITE)?;
                    if t == 0 {
                        fpsr_t_clear(b);
                    }
                }
            }
            if m != 0 {
                Gr(ops[0] as u8).set(b, new_base);
            }
        }
        Insn::Fldd | Insn::Fstd => {
            // ops = [b, t, off]。Format 3/Format 43-44 系の長変位
            // （LDD/STD と同じ im10a+m+a+i レイアウト）。
            let w = u64::from(word);
            let i = w & 1;
            let im10a = (w >> 4) & 0x3ff;
            let d16 = (((-(i as i64)) as u64) << 13 | (im10a << 3)) as u16 as i16 as i64;
            let m = ma_to_m((w >> 2) & 3);
            let zero = k(b, 0);
            let (ea, new_base) = gva(b, ops[0], zero, d16 as u64, m);
            if insn == Insn::Fldd {
                let v: B::V<W64> = b.load(ea, DATA_READ)?;
                b.set(Fpr(ops[1] as u8).state(), v);
            } else {
                let v = b.get(Fpr(ops[1] as u8).state());
                b.store(ea, v, DATA_WRITE)?;
                if ops[1] == 0 {
                    fpsr_t_clear(b);
                }
            }
            if m != 0 {
                Gr(ops[0] as u8).set(b, new_base);
            }
        }
        Insn::FldwO | Insn::FldwO0 | Insn::FstwO | Insn::FstwO0 => {
            // ops = [b, f, offa, a]。長変位のワード形。
            // FldwO0/FstwO0（Format 43、opcode 0x17/0x1f、bit2=0）
            // はベース更新なし。FldwO/FstwO（0x16/0x1e、Format 44）
            // は a=1 が事前、a=0 が事後。
            // Ref: SPEC-PARISC-20 §FLDW/FSTW（Formats 43/44）.
            let has_mod = matches!(insn, Insn::FldwO | Insn::FstwO);
            let m: i64 = if has_mod {
                if ops[3] != 0 { -1 } else { 1 }
            } else {
                0
            };
            let d16 = expand_12a(u64::from(word));
            let zero = k(b, 0);
            let (ea, new_base) = gva(b, ops[0], zero, d16, m);
            let t = ops[1];
            if matches!(insn, Insn::FldwO | Insn::FldwO0) {
                let v: B::V<W32> = b.load(ea, DATA_READ)?;
                let v = b.zext::<W32, W64>(v);
                fpr_set_w(b, t, v);
            } else {
                let v = fpr_get_w(b, t);
                let v = b.trunc::<W64, W32>(v);
                b.store(ea, v, DATA_WRITE)?;
            }
            if m != 0 {
                Gr(ops[0] as u8).set(b, new_base);
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}
