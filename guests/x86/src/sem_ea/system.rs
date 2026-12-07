// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! セグメント・特権・システム制御・I/O・時刻・MSR 関連命令（`rdmsr`・`rdrand`・`sgdt`・`fsgsbase` 等）の意味論である。

use polyisa_sem::{Backend, Cmp, Flow, W8, W16, W32, W64, Width};

use super::gpr_alu::bor;
use super::stack_flow::{asize_mask, int_real, jmp_rel, load_far_ptr, pop_v, push_v, sp_add_iw};
use crate::MapDec;
use crate::decode::{self, Hw, Rm};
use crate::sem::{self, FLAG_CF, Gpr, eflags_ref, eip_ref, pick};

/// IN AL/AX/EAX, port。ポート番号は 16 ビットで、読み出した
/// 値はアキュムレータへ入る。フラグは変わらない。
pub fn io_in<B: Backend>(b: &mut B, w: u8, port: B::V<W64>, d: &MapDec) -> Flow<B> {
    match w {
        8 => {
            let v = b.port_in::<W8>(port)?;
            W8::put(b, Gpr(0), d, v);
        }
        16 => {
            let v = b.port_in::<W16>(port)?;
            W16::put(b, Gpr(0), d, v);
        }
        _ => {
            let v = b.port_in::<W32>(port)?;
            W32::put(b, Gpr(0), d, v);
        }
    }
    Ok(())
}

/// OUT port, AL/AX/EAX。アキュムレータの値をポートへ書く。
/// フラグは変わらない。
pub fn io_out<B: Backend>(b: &mut B, w: u8, port: B::V<W64>, d: &MapDec) -> Flow<B> {
    match w {
        8 => {
            let v = W8::get(b, Gpr(0), d);
            b.port_out::<W8>(port, v)
        }
        16 => {
            let v = W16::get(b, Gpr(0), d);
            b.port_out::<W16>(port, v)
        }
        _ => {
            let v = W32::get(b, Gpr(0), d);
            b.port_out::<W32>(port, v)
        }
    }
}

/// RDTSC: EDX:EAX = 仮想タイムスタンプ。現段階は決定論的な 0（時間モデル未実装）。
pub fn rdtsc<B: Backend>(b: &mut B) -> Flow<B> {
    let z = b.konst::<W32>(0);
    decode::gwr32(b, Gpr(0), z);
    decode::gwr32(b, Gpr(2), z);
    Ok(())
}

/// RDTSCP。RDTSC に加えて ECX に TSC_AUX を返す（0 固定）。
pub fn rdtscp<B: Backend>(b: &mut B) -> Flow<B> {
    rdtsc(b)?;
    let z = b.konst::<W32>(0);
    decode::gwr32(b, Gpr(1), z);
    Ok(())
}

/// CLZERO。rAX が指す 64 バイト領域を 0 で埋める。アドレスは
/// アドレスサイズに折り返す。
pub fn clzero<B: Backend>(b: &mut B, d: &MapDec) -> Flow<B> {
    let base = sem::read64(b, Gpr(0));
    let m = b.konst::<W64>(asize_mask(d.asize));
    let a = b.and::<W64>(base, m);
    let z = b.konst::<W64>(0);
    for i in 0..8u64 {
        let off = b.konst::<W64>(i * 8);
        let ad = b.add::<W64>(a, off);
        b.store::<W64>(ad, z, sem::DATA_WRITE)?;
    }
    Ok(())
}

/// RDPRU。ECX が選ぶ AMD プロセッサレジスタ（0=MPERF, 1=APERF）
/// を EDX:EAX に返す。時間モデル未実装のため RDTSC と同じく
/// 決定論的な 0（選択子が無効でも #GP はモデル化せず 0）。
pub fn rdpru<B: Backend>(b: &mut B) -> Flow<B> {
    let z = b.konst::<W32>(0);
    decode::gwr32(b, Gpr(0), z);
    decode::gwr32(b, Gpr(2), z);
    Ok(())
}

/// MOV Sreg, r/m16。セレクタをロードする。実機ではディスクリプタ
/// キャッシュの再解決が起きるが、ユーザモードのエミュレーションでは
/// FS/GS ベースは OS の仕掛け（arch_prctl / set_thread_area）で別途
/// 決まるため、ここではセレクタ値の観測だけをモデルにする。
pub fn mov_sr_ld<B: Backend>(b: &mut B, s: u8, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v = decode::rd16(b, ea)?;
    b.set(sem::sreg_ref(s), v);
    Ok(())
}

/// MOV r/m16, Sreg。
pub fn mov_sr_st<B: Backend>(b: &mut B, s: u8, ea: &Rm<B::V<W64>>) -> Result<(), B::Exit> {
    let v: B::V<W16> = b.get(sem::sreg_ref(s));
    decode::wr16(b, ea, v)
}

/// PUSH sreg。ゼロ拡張したセレクタをスタック幅で積む
/// （64bit モードは 8 バイトスロット、32bit は 4 バイト）。
/// 80386 実モードの o32 形では SP をオペランド幅（4）で引き、
/// word だけを新しい SP に書く（SST 80386 実測）。
pub fn push_sr<B: Backend>(b: &mut B, s: u8, sw: u8, sa: u8, sseg: u64) -> Flow<B> {
    let v: B::V<W16> = b.get(sem::sreg_ref(s));
    if sa == 16 && b.param::<crate::StackWrapParam>() == crate::STACK_WRAP_WRAP {
        let sp = Gpr(4);
        let delta = u64::from(sw / 8);
        let cur: B::V<W32> = b.get(sp.state());
        let m16 = b.konst::<W32>(0xFFFF);
        let k = b.konst::<W32>(delta as u32);
        let np32 = b.sub::<W32>(cur, k);
        let lo = b.and::<W32>(np32, m16);
        let nm = b.konst::<W32>(0xFFFF_0000);
        let hi = b.and::<W32>(cur, nm);
        let np = b.or::<W32>(hi, lo);
        let off = b.zext::<W32, W64>(lo);
        let sg = b.konst::<W64>(sseg);
        let a = b.add::<W64>(off, sg);
        let ws = Some((sseg | decode::WSEG_SS, off));
        decode::mem_store::<B, W16>(b, a, ws, v)?;
        b.set(sp.state(), np);
        return Ok(());
    }
    let v64 = b.zext::<W16, W64>(v);
    push_v(b, sw, v64, sa, sseg)
}

/// POP sreg。スタック幅で取り出し下位 16 ビットをセレクタへ書く
/// （ベースは変えない。`mov_sr_ld` の注記を参照）。
/// 80386 実モードの o32 形では word だけを読み、SP は
/// オペランド幅（4）で進む（SST 80386 実測）。
pub fn pop_sr<B: Backend>(b: &mut B, s: u8, sw: u8, sa: u8, sseg: u64) -> Flow<B> {
    let v = if sa == 16 && b.param::<crate::StackWrapParam>() == crate::STACK_WRAP_WRAP {
        let v = pop_v(b, 16, sa, sseg)?;
        if sw > 16 {
            sp_add_iw(b, u16::from(sw / 8) - 2, sa);
        }
        v
    } else {
        pop_v(b, sw, sa, sseg)?
    };
    let v16: B::V<W16> = b.trunc::<W64, W16>(v);
    b.set(sem::sreg_ref(s), v16);
    Ok(())
}

/// ARPL r/m16, r16。dst の RPL（下位 2 ビット）が src より小さければ
/// src の RPL に揃えて ZF=1、そうでなければ ZF=0。
pub fn arpl<B: Backend>(
    b: &mut B,
    d: &MapDec,
    ea: &Rm<B::V<W64>>,
    eip: u32,
    mode: u8,
    sa: u8,
    sseg: u64,
) -> Result<(), B::Exit> {
    // ARPL は保護モード専用。実モードで実行すると #UD（割り込み 6）。
    if mode == 16 {
        return int_real(b, eip, 0, 6, sa, sseg);
    }
    let dst = decode::rd16(b, ea)?;
    let src = decode::grd16(b, decode::reg(d));
    let m = b.konst::<W16>(3);
    let dr = b.and::<W16>(dst, m);
    let sr = b.and::<W16>(src, m);
    let lt = b.cmp::<W16>(Cmp::LtU, dr, sr);
    let dr_new = b.select::<W16>(lt, sr, dr);
    let keep = b.konst::<W16>(0xFFFC);
    let upper = b.and::<W16>(dst, keep);
    let nv = b.or::<W16>(upper, dr_new);
    decode::wr16(b, ea, nv)?;
    let old: B::V<W32> = b.get(eflags_ref());
    let nzf = b.konst::<W32>(!sem::FLAG_ZF);
    let cleared = b.and::<W32>(old, nzf);
    let zf = pick(b, lt, sem::FLAG_ZF);
    let efl = b.or::<W32>(cleared, zf);
    b.set(eflags_ref(), efl);
    Ok(())
}

/// SYSENTER。i386 のシステムコール ABI（eax=番号、ebx,ecx,edx,esi,
/// edi,ebp=引数）は INT 0x80 と同じなので同じトラップで表す。
/// vdso の __kernel_vsyscall は sysenter の次の命令が sysexit の
/// 戻り先になるよう構成されるため、継続位置の扱いも一致する。
pub fn sysenter<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    sem::int80(b, eip)
}

/// SYSEXIT。REX.W なしは edx→eip・ecx→esp、REX.W ありは
/// rdx→rip・rcx→rsp に機械的に従う（特権遷移はモデル外）。
pub fn sysexit<B: Backend>(b: &mut B, w: u8) -> Flow<B> {
    let (tgt, nsp) = if w == 64 {
        (decode::grd64(b, Gpr(2)), decode::grd64(b, Gpr(1)))
    } else {
        let t = decode::grd32(b, Gpr(2));
        let s = decode::grd32(b, Gpr(1));
        (b.zext::<W32, W64>(t), b.zext::<W32, W64>(s))
    };
    let e: B::V<W32> = b.trunc::<W64, W32>(tgt);
    b.set(eip_ref(), e);
    sem::write64(b, Gpr(4), nsp);
    b.jump(tgt);
    Ok(())
}

/// LES/LDS（C4/C5）。m16:16 の far ポインタを読み、オフセットを
/// 汎用レジスタ、セレクタをセグメントレジスタ `s`（ES=0,DS=3）へ書く。
/// mod=11 は #UD 相当なので何もしない。
pub fn load_far<B: Backend>(b: &mut B, w: u8, d: &MapDec, rm: &Rm<B::V<W64>>, s: u8) -> Flow<B> {
    let Some((off, seg)) = load_far_ptr(b, w, rm)? else {
        return Ok(());
    };
    match w {
        16 => {
            let off16: B::V<W16> = b.trunc::<W64, W16>(off);
            decode::gwr16(b, decode::reg(d), off16);
        }
        64 => decode::gwr64(b, decode::reg(d), off),
        _ => {
            let off32: B::V<W32> = b.trunc::<W64, W32>(off);
            decode::gwr32(b, decode::reg(d), off32);
        }
    }
    b.set(sem::sreg_ref(s), seg);
    Ok(())
}

/// BOUND Gv, Mp（80186）。添字レジスタが [lo, hi]（符号付き）の外なら
/// 実モードでは割り込み 5。フォールト時に積む IP は命令先頭（len=0）。
#[allow(clippy::too_many_arguments)]
pub fn bound<B: Backend>(
    b: &mut B,
    w: u8,
    d: &MapDec,
    rm: &Rm<B::V<W64>>,
    eip: u32,
    mode: u8,
    sa: u8,
    sseg: u64,
) -> Flow<B> {
    let Rm::Mem { a, wseg } = rm else {
        return Ok(());
    };
    let sz = b.konst::<W64>(u64::from(w / 8));
    let a2 = b.add::<W64>(*a, sz);
    if w == 16 {
        let lo: B::V<W16> = decode::mem_load(b, *a, *wseg)?;
        let hi: B::V<W16> = decode::mem_load(b, a2, *wseg)?;
        let idx = decode::grd16(b, decode::reg(d));
        bound_chk::<B, W16>(b, idx, lo, hi, eip, mode, sa, sseg)
    } else {
        let lo: B::V<W32> = decode::mem_load(b, *a, *wseg)?;
        let hi: B::V<W32> = decode::mem_load(b, a2, *wseg)?;
        let idx = decode::grd32(b, decode::reg(d));
        bound_chk::<B, W32>(b, idx, lo, hi, eip, mode, sa, sseg)
    }
}

#[allow(clippy::too_many_arguments)]
fn bound_chk<B: Backend, W: Width>(
    b: &mut B,
    idx: B::V<W>,
    lo: B::V<W>,
    hi: B::V<W>,
    eip: u32,
    mode: u8,
    sa: u8,
    sseg: u64,
) -> Flow<B> {
    let under = b.cmp::<W>(Cmp::LtS, idx, lo);
    let over = b.cmp::<W>(Cmp::GtS, idx, hi);
    let bad = bor(b, under, over);
    if mode == 16 {
        b.if_then(bad, |b| int_real(b, eip, 0, 5, sa, sseg))
    } else {
        // 保護モードの #BR ハンドラは本格実装で足す。
        use polyisa_sem::{ExceptionKind, GuestException};
        b.if_then(bad, |b| {
            Err(b.raise(GuestException {
                kind: ExceptionKind::Break,
                code: 5,
                addr: Some(eip as u64),
                in_delay_slot: false,
            }))
        })
    }
}

/// SMSW r/m16（80286 実モード）。`msw` 挙動パラメータの値を書く。
/// `reg` 形では機種依存の上位ビットは書かない（`msw` は 16 ビット値）。
pub fn smsw<B: Backend>(b: &mut B, rm: &Rm<B::V<W64>>) -> Flow<B> {
    let m = u64::from(b.param::<crate::MswParam>()) as u16;
    let v = b.konst::<W16>(m);
    decode::wr16(b, rm, v)
}

/// LMSW r/m16。PE ビットを立てる書き込みはどのモードでも例外と
/// する（CR0 を持たないモデルの近似）。PE=0 の書き込みは MSW を
/// 変えない。
pub fn lmsw<B: Backend>(b: &mut B, rm: &Rm<B::V<W64>>, eip: u32) -> Flow<B> {
    let v: B::V<W16> = decode::rd16(b, rm)?;
    let one = b.konst::<W16>(1);
    let pe = b.and::<W16>(v, one);
    let zero = b.konst::<W16>(0);
    let on = b.cmp::<W16>(Cmp::Ne, pe, zero);
    use polyisa_sem::{ExceptionKind, GuestException};
    b.if_then(on, |b| {
        Err(b.raise(GuestException {
            kind: ExceptionKind::Undefined,
            code: 0x000F_0106,
            addr: Some(eip as u64),
            in_delay_slot: false,
        }))
    })
}

/// SGDT/SIDT。limit(16) + base(32 または 64) をメモリに書く。
/// `idt` で対象レジスタを選ぶ。80286 ではベースが 24 ビットだが
/// 32 ビット幅で書く近似（上位バイトは実機では不定）。
fn sdtr<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8, idt: bool) -> Result<(), B::Exit> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    let (base_r, lim_r) = if idt {
        (sem::idtr_base_ref(), sem::idtr_limit_ref())
    } else {
        (sem::gdtr_base_ref(), sem::gdtr_limit_ref())
    };
    // 6/10 バイトのアクセスをまとめて限界検査してから書く
    // （分割書き込みだと前半だけコミットされ得る）。
    if let Some((seg, _)) = wseg {
        let (off, _) = decode::wseg_off(b, *a, *wseg).unwrap();
        let n = if mode == 64 { 10 } else { 6 };
        decode::seg_limit_chk_n(b, off, *seg, n)?;
    }
    let lim: B::V<W16> = b.get(lim_r);
    decode::mem_store::<B, W16>(b, *a, *wseg, lim)?;
    let k2 = b.konst::<W64>(2);
    let a2 = b.add::<W64>(*a, k2);
    let base: B::V<W64> = b.get(base_r);
    if mode == 64 {
        decode::mem_store::<B, W64>(b, a2, *wseg, base)
    } else {
        let base32 = b.trunc::<W64, W32>(base);
        decode::mem_store::<B, W32>(b, a2, *wseg, base32)
    }
}

/// LGDT/LIDT。limit(16) + base(32 または 64) をメモリから読む。
/// 80286 のベースは 24 ビットだが 32 ビット読む近似。
fn ldtr_load<B: Backend>(
    b: &mut B,
    ea: &Rm<B::V<W64>>,
    mode: u8,
    idt: bool,
) -> Result<(), B::Exit> {
    let Rm::Mem { a, wseg } = ea else {
        return Ok(());
    };
    let lim: B::V<W16> = decode::mem_load(b, *a, *wseg)?;
    let k2 = b.konst::<W64>(2);
    let a2 = b.add::<W64>(*a, k2);
    let base: B::V<W64> = if mode == 64 {
        decode::mem_load::<B, W64>(b, a2, *wseg)?
    } else {
        let v: B::V<W32> = decode::mem_load(b, a2, *wseg)?;
        b.zext::<W32, W64>(v)
    };
    let (base_r, lim_r) = if idt {
        (sem::idtr_base_ref(), sem::idtr_limit_ref())
    } else {
        (sem::gdtr_base_ref(), sem::gdtr_limit_ref())
    };
    b.set(base_r, base);
    b.set(lim_r, lim);
    Ok(())
}

/// SLDT/STR。セレクタを格納する。実モードでは全世代で #UD
/// （Intel 80386 PRM: "not recognized in Real Address Mode"）。
/// r/m32 以上の格納先では上位ビットは不定のはずだが、W16 の
/// まま書く近似。
pub fn sldt<B: Backend>(
    b: &mut B,
    is_str: bool,
    rm: &Rm<B::V<W64>>,
    mode: u8,
    eip: u32,
    sa: u8,
    sseg: u64,
) -> Flow<B> {
    if mode == 16 {
        return int_real(b, eip, 0, 6, sa, sseg);
    }
    let sel: B::V<W16> = b.get(if is_str {
        sem::tr_ref()
    } else {
        sem::ldtr_ref()
    });
    decode::wr16(b, rm, sel)
}

/// LLDT/LTR。実モードでは #UD。ディスクリプタ検査を持たないので
/// セレクタをそのまま格納する。
pub fn lldt<B: Backend>(
    b: &mut B,
    is_ltr: bool,
    rm: &Rm<B::V<W64>>,
    mode: u8,
    eip: u32,
    sa: u8,
    sseg: u64,
) -> Flow<B> {
    if mode == 16 {
        return int_real(b, eip, 0, 6, sa, sseg);
    }
    let sel: B::V<W16> = decode::rd16(b, rm)?;
    b.set(
        if is_ltr {
            sem::tr_ref()
        } else {
            sem::ldtr_ref()
        },
        sel,
    );
    Ok(())
}

/// VERR/VERW。実モードでは #UD。ディスクリプタを持たないモデル
/// では全セレクタの検査が失敗するので ZF=0 とする。セレクタ
/// 自体は読まない（読んでも検査結果は変わらない近似）。
pub fn verrw<B: Backend>(b: &mut B, mode: u8, eip: u32, sa: u8, sseg: u64) -> Flow<B> {
    if mode == 16 {
        return int_real(b, eip, 0, 6, sa, sseg);
    }
    let f: B::V<W32> = b.get(eflags_ref());
    let nzf = b.konst::<W32>(!sem::FLAG_ZF);
    let v = b.and::<W32>(f, nzf);
    b.set(eflags_ref(), v);
    Ok(())
}

/// LAR/LSL。実モードでは #UD。ディスクリプタを持たないモデルでは
/// 全セレクタが無効なので ZF=0・dest 不変とする。
pub fn lar_lsl<B: Backend>(b: &mut B, mode: u8, eip: u32, sa: u8, sseg: u64) -> Flow<B> {
    verrw(b, mode, eip, sa, sseg)
}

/// RDRAND/RDSEED。真のエントロピー源は持たないので
/// `rand_seed` パラメータを混ぜた splitmix64 の決定的列を
/// 返す。常に成功（CF=1、他のフラグは 0）。
fn rand_next<B: Backend>(b: &mut B) -> B::V<W64> {
    let s: B::V<W64> = b.get(sem::rand_state_ref());
    let g = b.konst::<W64>(0x9E37_79B9_7F4A_7C15);
    let ns = b.add::<W64>(s, g);
    b.set(sem::rand_state_ref(), ns);
    let p = u64::from(b.param::<crate::RandSeedParam>());
    let seed = b.konst::<W64>(p);
    let mut z = b.add::<W64>(ns, seed);
    let k30 = b.konst::<W64>(30);
    let sh = b.shr_l::<W64>(z, k30);
    z = b.xor::<W64>(z, sh);
    let m1 = b.konst::<W64>(0xBF58_476D_1CE4_E5B9);
    z = b.mul::<W64>(z, m1);
    let k27 = b.konst::<W64>(27);
    let sh = b.shr_l::<W64>(z, k27);
    z = b.xor::<W64>(z, sh);
    let m2 = b.konst::<W64>(0x94D0_49BB_1331_11EB);
    z = b.mul::<W64>(z, m2);
    let k31 = b.konst::<W64>(31);
    let sh = b.shr_l::<W64>(z, k31);
    b.xor::<W64>(z, sh)
}

/// RDFSBASE/RDGSBASE/WRFSBASE/WRGSBASE（F3 0F AE /0-/3）。
/// FS/GS base を GPR とやり取りする。16 ビット形は無いので
/// o64 以外は 32 ビットで扱う。
pub fn fsgsbase<B: Backend>(
    b: &mut B,
    w: u8,
    rm: &Rm<B::V<W64>>,
    gs: bool,
    wr: bool,
    _d: &MapDec,
) -> Flow<B> {
    let Rm::Reg(g) = rm else {
        return Ok(());
    };
    let base = if gs {
        sem::gs_base_ref()
    } else {
        sem::fs_base_ref()
    };
    if wr {
        let v: B::V<W64> = if w == 64 {
            decode::grd64(b, *g)
        } else {
            let v = decode::grd32(b, *g);
            b.zext::<W32, W64>(v)
        };
        b.set(base, v);
    } else {
        let cur: B::V<W64> = b.get(base);
        if w == 64 {
            decode::gwr64(b, *g, cur);
        } else {
            let v = b.trunc::<W64, W32>(cur);
            decode::gwr32(b, *g, v);
        }
    }
    Ok(())
}

/// RDSSPD/RDSSPQ（F3 0F 1E /1）。影響スタックはモデル化
/// しないので dest は 0 固定。
pub fn rdssp<B: Backend>(b: &mut B, w: u8, rm: &Rm<B::V<W64>>, _d: &MapDec) -> Flow<B> {
    let Rm::Reg(g) = rm else {
        return Ok(());
    };
    if w == 64 {
        let z = b.konst::<W64>(0);
        decode::gwr64(b, *g, z);
    } else {
        let z = b.konst::<W32>(0);
        decode::gwr32(b, *g, z);
    }
    Ok(())
}

/// マスクされていない x87 例外が残っているか。FCW/FSW の
/// 下位 6 ビットを見る。ES/B は派生表示なので判定には使わない。
pub fn x87_has_unmasked_pending<B: Backend>(b: &mut B) -> B::B {
    let fsw: B::V<W16> = b.get(sem::fsw_ref());
    let fcw: B::V<W16> = b.get(sem::fcw_ref());
    let exc_mask = b.konst::<W16>(0x3f);
    let fbits = b.and::<W16>(fsw, exc_mask);
    let cbits = b.and::<W16>(fcw, exc_mask);
    let not_c = b.not::<W16>(cbits);
    let pending = b.and::<W16>(fbits, not_c);
    let z16 = b.konst::<W16>(0);
    b.cmp::<W16>(Cmp::Ne, pending, z16)
}

/// x87 浮動小数点例外（#MF 相当）。実際の配送は先行する
/// unmasked exception が残った状態で次の x87 命令/FWAIT を
/// 実行しようとしたときに起こる。
pub fn fp_exception<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    Err(b.raise(GuestException {
        kind: ExceptionKind::Fp,
        code: 16,
        addr: Some(u64::from(eip)),
        in_delay_slot: false,
    }))
}

/// 実モード側の #MF 通知。実行を例外 exit で打ち切り、呼び出し側が
/// IVT vector 16 へ配送する。`int_real` を直接呼ぶと jump だけでは
/// 命令本体の残りを打ち切れないため、この例外を使う。
pub fn fp_exception_real<B: Backend>(b: &mut B) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    Err(b.raise(GuestException {
        kind: ExceptionKind::Trap,
        code: 16,
        addr: None,
        in_delay_slot: false,
    }))
}

/// 特権違反・保護違反（#GP(0)相当）。
pub fn protection<B: Backend>(b: &mut B, eip: u32) -> Flow<B> {
    use polyisa_sem::{ExceptionKind, GuestException};
    Err(b.raise(GuestException {
        kind: ExceptionKind::Protection,
        code: 0x0D,
        addr: Some(u64::from(eip)),
        in_delay_slot: false,
    }))
}

/// システムモード側の RDMSR。IA32_MISC_ENABLE (0x1a0) だけを
/// モデル化し、その他の MSR は 0 を返す最小近似にする。
pub fn rdmsr<B: Backend>(b: &mut B) -> Flow<B> {
    let ecx = decode::grd32(b, Gpr(1));
    let ia32_misc = b.konst::<W32>(0x1a0);
    let is_misc = b.cmp::<W32>(Cmp::Eq, ecx, ia32_misc);
    let v: B::V<W64> = b.get(crate::sem::misc_enable_ref());
    let lo = b.trunc::<W64, W32>(v);
    let sh = b.konst::<W64>(32);
    let hi64 = b.shr_l::<W64>(v, sh);
    let hi = b.trunc::<W64, W32>(hi64);
    let z = b.konst::<W32>(0);
    let eax = b.select::<W32>(is_misc, lo, z);
    let edx = b.select::<W32>(is_misc, hi, z);
    decode::gwr32(b, Gpr(0), eax);
    decode::gwr32(b, Gpr(2), edx);
    Ok(())
}

/// システムモード側の WRMSR。IA32_MISC_ENABLE だけを保持し、
/// その他の MSR への書き込みは無視する最小近似にする。
pub fn wrmsr<B: Backend>(b: &mut B) -> Flow<B> {
    let ecx = decode::grd32(b, Gpr(1));
    let ia32_misc = b.konst::<W32>(0x1a0);
    let is_misc = b.cmp::<W32>(Cmp::Eq, ecx, ia32_misc);
    let lo32 = decode::grd32(b, Gpr(0));
    let hi32 = decode::grd32(b, Gpr(2));
    let lo = b.zext::<W32, W64>(lo32);
    let hi0 = b.zext::<W32, W64>(hi32);
    let sh = b.konst::<W64>(32);
    let hi = b.shl::<W64>(hi0, sh);
    let v = b.or::<W64>(lo, hi);
    let old: B::V<W64> = b.get(crate::sem::misc_enable_ref());
    let new = b.select::<W64>(is_misc, v, old);
    b.set(crate::sem::misc_enable_ref(), new);
    Ok(())
}

/// RDPID r。TSC_AUX の内容を返す命令だが、エミュレータは
/// TSC_AUX を 0 に固定する。
pub fn rdpid<B: Backend>(b: &mut B, w: u8, rm: &Rm<B::V<W64>>, _d: &MapDec) -> Flow<B> {
    let Rm::Reg(g) = rm else {
        return Ok(());
    };
    if w == 64 {
        let z = b.konst::<W64>(0);
        decode::gwr64(b, *g, z);
    } else {
        let z = b.konst::<W32>(0);
        decode::gwr32(b, *g, z);
    }
    Ok(())
}

/// URDMSR/UWRMSR の最小ユーザーモデル。公開された user MSR は
/// IA32_UARCH_MISC_CTL だけで、ここではマイクロアーキテクチャ
/// 制御なので値を 0 固定・書き込み無視にする。
pub fn urdmsr<B: Backend>(b: &mut B, rm: &Rm<B::V<W64>>) -> Flow<B> {
    if let Rm::Reg(g) = rm {
        let z = b.konst::<W64>(0);
        decode::gwr64(b, *g, z);
    }
    Ok(())
}

/// RDPMC。PMU をモデル化しないのでカウンタは 0。ECX の選択子は
/// そのまま残し、EDX:EAX を 0 にする。
pub fn rdpmc<B: Backend>(b: &mut B) -> Flow<B> {
    let z = b.konst::<W32>(0);
    decode::gwr32(b, Gpr(0), z);
    decode::gwr32(b, Gpr(2), z);
    Ok(())
}

/// RDRAND/RDSEED r。決定的列を書き込み、CF=1・他のフラグは 0。
pub fn rdrand<B: Backend>(b: &mut B, w: u8, rm: &Rm<B::V<W64>>, _d: &MapDec) -> Flow<B> {
    let z = rand_next(b);
    let Rm::Reg(g) = rm else {
        return Ok(());
    };
    match w {
        16 => {
            let v = b.trunc::<W64, W16>(z);
            decode::gwr16(b, *g, v);
        }
        64 => decode::gwr64(b, *g, z),
        _ => {
            let v = b.trunc::<W64, W32>(z);
            decode::gwr32(b, *g, v);
        }
    }
    // CF=1、OF/SF/ZF/AF/PF=0。
    let f: B::V<W32> = b.get(eflags_ref());
    let keep = b.konst::<W32>(
        !(sem::FLAG_CF | sem::FLAG_PF | sem::FLAG_AF | sem::FLAG_ZF | sem::FLAG_SF | sem::FLAG_OF),
    );
    let clr = b.and::<W32>(f, keep);
    let cf = b.konst::<W32>(sem::FLAG_CF);
    let v = b.or::<W32>(clr, cf);
    b.set(eflags_ref(), v);
    Ok(())
}

/// RDPKRU。EAX=PKRU、EDX=0。ECX は入力（0 以外で #GP）で
/// 出力ではないが、#GP はモデル化しないので ECX は触れない。
pub fn rdpkru<B: Backend>(b: &mut B) -> Flow<B> {
    let p: B::V<W64> = b.get(sem::pkru_ref());
    let v = b.trunc::<W64, W32>(p);
    decode::gwr32(b, Gpr(0), v);
    let z = b.konst::<W32>(0);
    decode::gwr32(b, Gpr(2), z);
    Ok(())
}

/// WRPKRU。PKRU=EAX。ECX/EDX が 0 でない場合の #GP は
/// モデル化しない。
pub fn wrpkru<B: Backend>(b: &mut B) -> Flow<B> {
    let v = decode::grd32(b, Gpr(0));
    let w64 = b.zext::<W32, W64>(v);
    b.set(sem::pkru_ref(), w64);
    Ok(())
}

/// XBEGIN。トランザクション実行はモデル化しないので常に
/// アボートし、EAX=`tsx_abort` パラメータを書いて
/// フォールバックアドレスへ分岐する。アボート時の状態復元は
/// XBEGIN 直前の値なので、実質「EAX を書いて分岐」と等価。
pub fn xbegin<B: Backend>(b: &mut B, eip: u32, len: u32, rel: i64) -> Flow<B> {
    let code = u64::from(b.param::<crate::TsxAbortParam>()) as u32;
    let v = b.konst::<W32>(code);
    decode::gwr32(b, Gpr(0), v);
    jmp_rel(b, eip, len, rel)
}

/// XTEST。トランザクションはモデル化しないので実行中は
/// 常に外 = ZF=1。他のフラグは不変。
pub fn xtest<B: Backend>(b: &mut B) -> Flow<B> {
    let f: B::V<W32> = b.get(eflags_ref());
    let zf = b.konst::<W32>(sem::FLAG_ZF);
    let v = b.or::<W32>(f, zf);
    b.set(eflags_ref(), v);
    Ok(())
}

/// TESTUI/UMWAIT。UIF は 0 固定、ウェイクは即時と近似する
/// ので CF=0。他のフラグは不変。
pub fn cf_clear<B: Backend>(b: &mut B) -> Flow<B> {
    let f: B::V<W32> = b.get(eflags_ref());
    let keep = b.konst::<W32>(!FLAG_CF);
    let v = b.and::<W32>(f, keep);
    b.set(eflags_ref(), v);
    Ok(())
}

/// MOVDIR64B/ENQCMD/ENQCMDS。reg が指す宛先へ src の
/// 64 バイトをコピーする。ダイレクトストアやキュー投入の
/// デバイス側振る舞いは持たないので通常のメモリ書き込み
/// として近似する。
pub fn movdir64b<B: Backend>(b: &mut B, dst: Gpr, src: &Rm<B::V<W64>>, m64: bool) -> Flow<B> {
    let Rm::Mem { a, .. } = src else {
        return Ok(());
    };
    // 宛先アドレスを持つレジスタはアドレス幅ではなく
    // レジスタ幅（m64 なら r64）で読む。
    let da: B::V<W64> = if m64 {
        decode::grd64(b, dst)
    } else {
        let v = decode::grd32(b, dst);
        b.zext::<W32, W64>(v)
    };
    for k in 0..8u64 {
        let ka = b.konst::<W64>(k * 8);
        let sa = b.add::<W64>(*a, ka);
        let v: B::V<W64> = b.load::<W64>(sa, sem::DATA_READ)?;
        let dd = b.add::<W64>(da, ka);
        b.store::<W64>(dd, v, sem::DATA_WRITE)?;
    }
    Ok(())
}

/// SGDT。
pub fn sgdt<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8) -> Flow<B> {
    sdtr(b, ea, mode, false)
}

/// SIDT。
pub fn sidt<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8) -> Flow<B> {
    sdtr(b, ea, mode, true)
}

/// LGDT。
pub fn lgdt<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8) -> Flow<B> {
    ldtr_load(b, ea, mode, false)
}

/// LIDT。
pub fn lidt<B: Backend>(b: &mut B, ea: &Rm<B::V<W64>>, mode: u8) -> Flow<B> {
    ldtr_load(b, ea, mode, true)
}

/// SFENCE/MFENCE/LFENCE/CLFLUSH。機能シミュレーションでは順序・
/// キャッシュの効果はないので何もしない。
pub fn mem_hint<B: Backend>(b: &mut B) -> Result<(), B::Exit> {
    let _ = b;
    Ok(())
}
