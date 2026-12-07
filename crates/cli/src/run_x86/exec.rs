// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86 の実行ループ（16/32/64/x32）・ステップ統括・プロファイリングおよび診断トレースである。

use polyisa_engine::bare::BareEnv;
use polyisa_engine::interp::InterpExit;
pub use polyisa_engine::run::{Outcome, TrapHandler, TrapOutcome};
use polyisa_guest_x86::sem;
use polyisa_mem::{Access, AccessKind, Align, Endian, VirtAddr};
use polyisa_sem::{Backend, ExceptionKind};

use super::amx_ace::{amx_tile_step, is_amx_tile_insn, is_gpr_vex_insn};
use super::avx10::avx10_step;
use super::legacy_decode::{DecodedX86, decode_x86};
use super::legacy_dispatch::dispatch;
use super::map_dispatch::dispatch_map;
use super::vcrypto_avxne::{avxne_step, vcrypto_step};
use super::x87_trans::x87_transcendental_step;
use super::xsave_xstore::{xrstorc_step, xsavec_step, xstore_step};

pub(super) fn acc_fetch() -> Access {
    Access {
        endian: Endian::Le,
        align: Align::Natural,
        kind: AccessKind::Fetch,
    }
}

pub(super) fn eip_of(env: &mut BareEnv) -> u32 {
    env.backend.get(polyisa_guest_x86::sem::eip_ref())
}

/// eip から実行する。fallthrough は eip を命令長だけ進める。
pub fn run(env: &mut BareEnv, entry: u32, sys: &mut impl TrapHandler, limit: u64) -> Outcome {
    run_mode(env, entry, sys, limit, false)
}

/// `is64` のとき REX 接頭辞を受け付ける実行ループ。
/// REX はデコード前に剥がし、レジスタ拡張と W ビットだけを意味論に渡す。
/// 64ビットのスタック・SIB・64ビットメモリ形式は逐次対応し、4GB 未満の静的バイナリを想定する。
pub fn run_mode(
    env: &mut BareEnv,
    entry: u32,
    sys: &mut impl TrapHandler,
    limit: u64,
    is64: bool,
) -> Outcome {
    run_mode_ex(
        env,
        entry,
        sys,
        limit,
        is64,
        polyisa_guest_x86::DEFAULT_FEATS,
        &polyisa_guest_x86::DEFAULT_PARAMS,
    )
}

/// `run_mode` に機能集合を渡す。`feats` は生成した `FEAT_*` のビット和で
/// `decode_model_ex` に渡る（ADR-0006、`--cpu` の配線）。
pub fn run_mode_ex(
    env: &mut BareEnv,
    entry: u32,
    sys: &mut impl TrapHandler,
    limit: u64,
    is64: bool,
    feats: u128,
    params: &polyisa_guest_x86::Params,
) -> Outcome {
    // 32 ビットゲストの実効アドレスは 32 ビットで折り返す。負のオフセットを含む
    // 加算が 4GiB を越えても未映射判定にならないよう、アクセス幅をここで絞る。
    let addr_mask = if is64 { u64::MAX } else { 0xffff_ffff };
    run_mode_go(
        env,
        entry,
        sys,
        limit,
        if is64 { 64 } else { 32 },
        addr_mask,
        feats,
        params,
    )
}

/// x32（ILP32）ABI の実行ループ。命令は x86-64 と同じ 64 ビットモードで
/// 動くが、ポインタは 32 ビットなので実効アドレスを 4GiB で折り返す。
pub fn run_mode_x32_ex(
    env: &mut BareEnv,
    entry: u32,
    sys: &mut impl TrapHandler,
    limit: u64,
    feats: u128,
    params: &polyisa_guest_x86::Params,
) -> Outcome {
    run_mode_go(env, entry, sys, limit, 64, 0xffff_ffff, feats, params)
}

/// `run_mode_ex`・`run_mode_x32_ex` の共有本体。`mode` は命令モード、
/// `addr_mask` は実効アドレスの折り返し幅。
#[allow(clippy::too_many_arguments)]
fn run_mode_go(
    env: &mut BareEnv,
    entry: u32,
    sys: &mut impl TrapHandler,
    limit: u64,
    mode: u8,
    addr_mask: u64,
    feats: u128,
    params: &polyisa_guest_x86::Params,
) -> Outcome {
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), entry);
    env.backend.addr_mask = addr_mask;
    // デコードモードは backend に置き、exec でのビット数切り替えを
    // ステップ毎の読み直しで追従できるようにする。
    env.backend.mode_tag = mode;
    // 挙動パラメータをバックエンドの表に流し込む（意味論が `param` で読む）。
    polyisa_guest_x86::install_params(&mut env.backend, params);
    // 呼び出し前に wait4 で止まっていれば、子から再開する。
    let _ = sys.on_block(env);
    // 直近の eip を記録する（POLYISA_HIST でフェッチ失敗時に吐出す診断）。
    let mut hist = std::collections::VecDeque::<(u32, String)>::with_capacity(33);
    let out = polyisa_engine::run::run(
        env,
        sys,
        limit,
        |env| u64::from(eip_of(env)),
        |env, sys| {
            let m = env.backend.mode_tag;
            step_x86(env, sys, if m == 0 { mode } else { m }, feats, &mut hist)
        },
    );
    // root が既に終わっているときの尻尾実行（fork した子の残り）が
    // 予算を使い切っても、初期プロセスの終了コードで締める。
    // 永久に回る子孫（デモン化）でエミュレータが止まらないように
    // する保険で、shell から見える終了コードとも一致する。
    if matches!(out, Outcome::StepLimit { .. }) && std::env::var_os("POLYISA_HIST").is_some() {
        for (e, i) in hist.iter() {
            eprintln!("hist {e:#x} {i}");
        }
    }
    match out {
        Outcome::StepLimit { .. } => match sys.root_exit_code() {
            Some(code) => Outcome::Exit(u64::from(code)),
            None => out,
        },
        _ => out,
    }
}

/// 16 ビット実モードの実行ループ。`eip` 状態は IP（16 ビット）、
/// セグメント基底はセレクタ<<4 で実モードの規則に従う。
pub fn run_m16(env: &mut BareEnv, entry: u32, sys: &mut impl TrapHandler, limit: u64) -> Outcome {
    // 既定は 8088 世代（SST 8088 の基準）。他世代は `run_m16_ex` に
    // モデルの機能・パラメータを渡す。
    run_m16_ex(
        env,
        entry,
        sys,
        limit,
        polyisa_guest_x86::model_feats("i8088"),
        &polyisa_guest_x86::model_params("i8088"),
    )
}

/// `run_m16` に機能集合を渡す（`--cpu` の配線）。
pub fn run_m16_ex(
    env: &mut BareEnv,
    entry: u32,
    sys: &mut impl TrapHandler,
    limit: u64,
    feats: u128,
    params: &polyisa_guest_x86::Params,
) -> Outcome {
    polyisa_guest_x86::install_params(&mut env.backend, params);
    env.backend.set(polyisa_guest_x86::sem::eip_ref(), entry);
    env.backend.addr_mask = match params.addr_wrap {
        polyisa_guest_x86::ADDR_WRAP_M20 => 0xF_FFFF,
        polyisa_guest_x86::ADDR_WRAP_M24 => 0xFF_FFFF,
        _ => u64::MAX,
    };
    let _ = sys.on_block(env);
    let mut hist = std::collections::VecDeque::<(u32, String)>::with_capacity(33);
    polyisa_engine::run::run(
        env,
        sys,
        limit,
        |env| u64::from(eip_of(env)),
        |env, sys| step_x86(env, sys, 16, feats, &mut hist),
    )
}

/// デバッグ系環境変数のキャッシュ。命令ごとに env::var_os を呼ぶと
/// 環境変数表の走査がホットパスに乗るので、プロセスで一度だけ読む。
/// いずれも起動前に設定する診断用で、実行中に変える用途はない。
pub(super) fn flag_hist() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_HIST").is_some())
}

pub(super) fn flag_no_map() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_NO_MAP").is_some())
}

/// メモリや可変幅タイル状態を直接扱う concrete 命令の 1 ステップ。
/// IR 経由の通常ディスパッチと同じく、前命令の分岐要求を消してから
/// 実行し、成功時は steps を進める。hook が対象外なら何も変えずに
/// `None` を返す。
fn concrete_step(
    env: &mut BareEnv,
    f: impl FnOnce(&mut BareEnv) -> Option<Result<(), InterpExit>>,
) -> Option<Result<(), InterpExit>> {
    env.backend.ctrl = polyisa_engine::interp::Ctrl::Fallthrough;
    let r = f(env)?;
    if r.is_ok() {
        if let polyisa_engine::interp::Ctrl::Jump(target) = env.backend.ctrl {
            env.pc = target;
        }
        env.steps += 1;
    }
    Some(r)
}

/// オペコード表経路の 1 命令。表に無いか `dispatch_map` が未対応なら `None`
/// で呼び出し側が従来経路に下りる。
/// interp 経路の区間計測（rdtsc。POLYISA_JIT_PROF 指定時のみ）。
/// JIT 側の prof と同じ単位で揃え、backend 比較を可能にする。
pub(super) static PROF_X86_DECODE: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub(super) static PROF_X86_STEP: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub(super) static PROF_X86_AFTERSTEP: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// interp 区間計測の有効化判定（POLYISA_JIT_PROF に揃える）。
pub(super) fn x86_prof() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_PROF").is_some())
}

pub(super) fn step_x86_map(
    env: &mut BareEnv,
    sys: &mut dyn TrapHandler,
    mode: u8,
    feats: u128,
    hist: &mut std::collections::VecDeque<(u32, String)>,
) -> Option<Result<(), Outcome>> {
    // 実モードでは eip 状態は IP（下位 16 ビット）で、
    // フェッチ番地は CS<<4 + IP。CS 基底を含める。
    let ip = eip_of(env);
    let csb = if mode == 16 {
        u64::from(env.backend.get(sem::sreg_ref(1))) * 16
    } else {
        0
    };
    let pc = if mode == 16 {
        csb + u64::from(ip & 0xFFFF)
    } else {
        u64::from(ip)
    };
    let mut buf = [0u8; 15];
    let mut n = 0usize;
    let prof = x86_prof();
    let ft0 = if prof { host_tsc() } else { 0 };
    while n < 15 {
        // 実モードでは IP が 16 ビットで折り返す（命令が IP=FFFF を跨ぐ）。
        // cs*16+ip が 20 ビットを超えるときも addr_mask で折り返す。
        let a = (if mode == 16 {
            csb + u64::from((ip as u16).wrapping_add(n as u16))
        } else {
            pc + n as u64
        }) & env.backend.addr_mask;
        if env
            .backend
            .mem
            .read(VirtAddr(a), &mut buf[n..n + 1], acc_fetch())
            .is_err()
        {
            break;
        }
        n += 1;
    }
    if prof {
        PROF_X86_DECODE.fetch_add(
            host_tsc().wrapping_sub(ft0),
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    let opd = match mode {
        16 => polyisa_guest_x86::MODE_OPD_O16,
        _ => polyisa_guest_x86::MODE_OPD_O32,
    };
    let adr = match mode {
        64 => polyisa_guest_x86::MODE_ADR_A64,
        16 => polyisa_guest_x86::MODE_ADR_A16,
        _ => polyisa_guest_x86::MODE_ADR_A32,
    };
    let mut modes =
        (opd << polyisa_guest_x86::MODE_OPD_SHIFT) | (adr << polyisa_guest_x86::MODE_ADR_SHIFT);
    if mode == 64 {
        modes |= polyisa_guest_x86::MODE_M64;
    }
    if mode == 16 && feats & polyisa_guest_x86::FEAT_I386 == 0 {
        // 386 より前の実モードでは FS/GS・0x66/0x67 接頭辞はなく、
        // 世代に応じて一部のオペコードは別名として実行される。
        let i186 = feats & polyisa_guest_x86::FEAT_I186 != 0;
        let i286 = feats & polyisa_guest_x86::FEAT_I286 != 0;
        let mut i = 0usize;
        while i < n && matches!(buf[i], 0x26 | 0x2E | 0x36 | 0x3E | 0xF0 | 0xF2 | 0xF3) {
            i += 1;
        }
        if i < n {
            if !i186 {
                // 8086/8088 の別名。60-6F は 70-7F の Jcc 別名、
                // C0/C1/C8/C9 は C2/C3/CA/CB、FF /7 は /6 push の別名。
                match buf[i] {
                    0x60..=0x6F => buf[i] |= 0x10,
                    0xC0 => buf[i] = 0xC2,
                    0xC1 => buf[i] = 0xC3,
                    0xC8 => buf[i] = 0xCA,
                    0xC9 => buf[i] = 0xCB,
                    0xFF if i + 1 < n && (buf[i + 1] >> 3) & 7 == 7 => {
                        buf[i + 1] = (buf[i + 1] & !0x38) | 0x30;
                    }
                    _ => {}
                }
            } else {
                // 80186/80286。0x63 は 286 から ARPL、残る 63-67 は
                // 73-77 の Jcc 別名として実行される。
                match buf[i] {
                    0x63 if !i286 => buf[i] |= 0x10,
                    0x64..=0x67 => buf[i] |= 0x10,
                    _ => {}
                }
            }
        }
    }
    // 実モードの SS 基底。デコード失敗時の #UD 配送でも使うので先に取る。
    let sseg = if mode == 16 {
        u64::from(env.backend.get(sem::sreg_ref(2))) << 4
    } else {
        0
    };
    let eip = if mode == 16 { ip & 0xFFFF } else { ip };
    // 命令長の上限。80286 の実モードは 10 バイト超で #GP、
    // 80386 以降は 15 バイト。
    let insn_len_lim = if mode == 16 {
        match env.backend.param::<polyisa_guest_x86::InsnLenParam>() {
            polyisa_guest_x86::INSN_LEN_L10 => 10u8,
            polyisa_guest_x86::INSN_LEN_L15 => 15,
            _ => u8::MAX,
        }
    } else {
        u8::MAX
    };
    // 80386 以降ではフェッチ位置自体が CS 限界（64KiB）を越えれば #GP。
    // 直前の命令が境界ぴったりに終わったとき IP は折り返さず
    // 0x1_0000 のまま届くので、デコードより先に検査する
    // （積まれる IP は 16 ビットに折られる。SST 80386 実測）。
    if mode == 16 && feats & polyisa_guest_x86::FEAT_I386 != 0 && u64::from(ip) >= 0x1_0000 {
        let r = env.step(|b| polyisa_guest_x86::sem_ea::int_real(b, ip, 0, 13, 16, sseg));
        return Some(x86_post_step(env, sys, ip, 0, 0, r, hist));
    }
    let md = match polyisa_guest_x86::decode_map(&buf[..n], modes, feats) {
        Some(md) => md,
        None => {
            // 80286 以降の実モードでは未定義命令は #UD（IVT 6 へ）。
            if mode == 16 && feats & polyisa_guest_x86::FEAT_I286 != 0 {
                // 命令長の #GP は #UD より先に評価される。無効なグループ
                // 値でもオペランド長は確定するので、8088/186 の別名形を
                // 仮にデコードして長さを見る（SST 80286 実測: C7 /7 で
                // 11 バイトなら #GP）。
                let alt = polyisa_guest_x86::decode_map(
                    &buf[..n],
                    modes,
                    feats & !polyisa_guest_x86::FEAT_I286,
                );
                let vec = match alt {
                    Some(alt) if alt.len > insn_len_lim => 13,
                    _ => 6,
                };
                let r = env.step(|b| polyisa_guest_x86::sem_ea::int_real(b, eip, 0, vec, 16, sseg));
                return Some(x86_post_step(env, sys, eip, 0, 0, r, hist));
            }
            return None;
        }
    };
    if md.len > insn_len_lim {
        let r = env.step(|b| polyisa_guest_x86::sem_ea::int_real(b, eip, 0, 13, 16, sseg));
        return Some(x86_post_step(env, sys, eip, 0, 0, r, hist));
    }
    // 80386 以降の実モードでは命令フェッチが CS 限界（64KiB）を
    // またぐと #GP。80286 以前は IP が 16 ビットで折り返す
    // （SST 80386 実測）。
    if mode == 16
        && feats & polyisa_guest_x86::FEAT_I386 != 0
        && u64::from(ip) + u64::from(md.len) > 0x1_0000
    {
        let r = env.step(|b| polyisa_guest_x86::sem_ea::int_real(b, eip, 0, 13, 16, sseg));
        return Some(x86_post_step(env, sys, eip, 0, 0, r, hist));
    }
    // 80386 以降では LOCK 接頭辞はメモリ宛ての RMW 命令にだけ有効で、
    // それ以外では #UD（SST 80386 実測）。80286 以前は無視される。
    // 形の可否はデコーダが MapDec.lock_ok に写す。ユーザーモードでは
    // CPU 例外配送をまだ持たないので Undefined 退出にする。
    if md.lock && !md.lock_ok {
        if mode == 16 {
            if feats & polyisa_guest_x86::FEAT_I386 != 0 {
                let r = env.step(|b| polyisa_guest_x86::sem_ea::int_real(b, eip, 0, 6, 16, sseg));
                return Some(x86_post_step(env, sys, eip, 0, 0, r, hist));
            }
        } else {
            let r = env.step(|b| polyisa_guest_x86::sem_ea::undefined(b, eip));
            return Some(x86_post_step(env, sys, eip, 0, 0, r, hist));
        }
    }
    // VEX のベクトル命令は XCR0[2:1]=11（SSE+AVX）が許可されている
    // ときだけ実行できる。未許可では #UD。BMI 系の GPR 演算はベクトル
    // 状態を使わず対象外、tile 系は XCR0[18:17] が独自の許可条件で
    // amx_tile_step が検査する。EVEX は別経路で検査済み。
    if md.vex && !md.evex && !is_gpr_vex_insn(&md.insn) && !is_amx_tile_insn(&md.insn) {
        let x0: u64 = env.backend.get(polyisa_guest_x86::sem::xcr0_ref());
        if x0 & 6 != 6 {
            let r = env.step(|b| polyisa_guest_x86::sem_ea::undefined(b, eip));
            return Some(x86_post_step(env, sys, eip, 0, 0, r, hist));
        }
    }
    let next_rip = pc + u64::from(md.len);
    // メモリアクセスの既定セグメント。実モードはセレクタ<<4 の基底で、
    // 上書き接頭辞は該当セグメントを、なければ BP/SP 系は SS、ほかは DS。
    let (seg, seg_ss, es) = if mode == 16 {
        let s = [
            env.backend.get(sem::sreg_ref(0)),
            env.backend.get(sem::sreg_ref(1)),
            env.backend.get(sem::sreg_ref(2)),
            env.backend.get(sem::sreg_ref(3)),
            env.backend.get(sem::sreg_ref(4)),
            env.backend.get(sem::sreg_ref(5)),
        ];
        let sel = |i: u8| u64::from(s[usize::from(i)]) << 4;
        let es = sel(0);
        // アクセスの既定セグメントが SS か（限界例外の #SS/#GP 選択）。
        let seg_ss = md.seg == 0x36 || (md.seg == 0 && polyisa_guest_x86::decode::ea_uses_ss(&md));
        let def = if polyisa_guest_x86::decode::ea_uses_ss(&md) {
            sseg
        } else {
            sel(3)
        };
        let ov = match md.seg {
            0x26 => es,
            0x2E => sel(1),
            0x36 => sseg,
            0x3E => sel(3),
            0x64 => sel(4),
            0x65 => sel(5),
            _ => 0,
        };
        (if md.seg != 0 { ov } else { def }, seg_ss, es)
    } else {
        let seg = match md.seg {
            0x64 => env.backend.get(sem::fs_base_ref()),
            0x65 => env.backend.get(sem::gs_base_ref()),
            _ => 0,
        };
        (seg, false, 0)
    };
    if let Some(r) = concrete_step(env, |env| {
        x87_transcendental_step(env, &md, mode, eip)
            .or_else(|| xsavec_step(env, &md, next_rip, seg, eip, mode))
            .or_else(|| xrstorc_step(env, &md, next_rip, seg, eip, mode))
            .or_else(|| xstore_step(env, &md))
            .or_else(|| avx10_step(env, &md, next_rip, seg, eip, mode))
            .or_else(|| avxne_step(env, &md, next_rip, seg, eip))
            .or_else(|| vcrypto_step(env, &md, next_rip, seg, eip))
            .or_else(|| amx_tile_step(env, &md, next_rip, seg, eip, feats))
    }) {
        let word = buf[..usize::from(md.len).min(16)]
            .iter()
            .rev()
            .fold(0u128, |w, c| (w << 8) | u128::from(*c));
        return Some(x86_post_step(
            env,
            sys,
            eip,
            u64::from(md.len),
            word,
            r,
            hist,
        ));
    }
    let r = env.step(|b| dispatch_map(b, &md, eip, next_rip, seg, seg_ss, sseg, es, mode, feats));
    let r = match r {
        Err(InterpExit::Exception(ref e))
            if mode == 16 && e.kind == polyisa_sem::ExceptionKind::Trap && e.code <= 0xFF =>
        {
            // 実モードではベクタ例外は IVT 経由で配送する（#SS/#GP/#NM 等。
            // 命令の実行を中断し、フォールトした命令の IP を積む）。
            env.step(|b| polyisa_guest_x86::sem_ea::int_real(b, eip, 0, e.code as u8, 16, sseg))
                .map(|_| true)
        }
        r => r,
    };
    if let Ok(false) = r {
        // 未移行。従来経路へ。
        return None;
    }
    let word = buf[..usize::from(md.len).min(16)]
        .iter()
        .rev()
        .fold(0u128, |w, c| (w << 8) | u128::from(*c));
    let res = x86_post_step(env, sys, eip, u64::from(md.len), word, r.map(|_| ()), hist);
    if mode == 16
        && res.is_ok()
        && matches!(env.backend.ctrl, polyisa_engine::interp::Ctrl::Jump(_))
    {
        // 実モードの近接制御移転は IP を 16 ビットで折り返す
        // （SST 80386 実測。ストレート進行の 0x1_0000 到達だけは
        // 折り返さず残して次フェッチの #GP を発火させる）。
        let v = eip_of(env) & 0xFFFF;
        env.backend.set(polyisa_guest_x86::sem::eip_ref(), v);
    }
    Some(res)
}

pub(super) fn step_x86(
    env: &mut BareEnv,
    sys: &mut dyn TrapHandler,
    mode: u8,
    feats: u128,
    hist: &mut std::collections::VecDeque<(u32, String)>,
) -> Result<(), Outcome> {
    let prof = x86_prof();
    let t0 = if prof { host_tsc() } else { 0 };
    let r = step_x86_inner(env, sys, mode, feats, hist);
    if prof {
        PROF_X86_STEP.fetch_add(
            host_tsc().wrapping_sub(t0),
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    r
}

fn step_x86_inner(
    env: &mut BareEnv,
    sys: &mut dyn TrapHandler,
    mode: u8,
    feats: u128,
    hist: &mut std::collections::VecDeque<(u32, String)>,
) -> Result<(), Outcome> {
    let is64 = mode == 64;
    let pc = eip_of(env) as u64;
    trace_insn(pc);
    divprobe(env, pc);
    if flag_hist() {
        if hist.len() == 32 {
            hist.pop_front();
        }
        hist.push_back((pc as u32, String::new()));
    }
    // オペコード表経路を先に試す。未移行の命令は従来のパターンデコードへ。
    if !flag_no_map()
        && let Some(r) = step_x86_map(env, sys, mode, feats, hist)
    {
        return r;
    }
    if mode == 16 {
        // 実モードは map 経路のみ。列挙経路は 32 ビット既定のため誤動作する。
        return Err(Outcome::Unimplemented {
            pc: u64::from(eip_of(env)),
            word: 0,
        });
    }
    step_x86_legacy(env, sys, is64, feats, hist)
}

/// 従来の列挙パターンデコード経路の 1 命令。
pub(super) fn step_x86_legacy(
    env: &mut BareEnv,
    sys: &mut dyn TrapHandler,
    is64: bool,
    feats: u128,
    hist: &mut std::collections::VecDeque<(u32, String)>,
) -> Result<(), Outcome> {
    let pc = eip_of(env) as u64;
    let prof = x86_prof();
    let dt0 = if prof { host_tsc() } else { 0 };
    let d = decode_x86(&env.backend.mem, pc, is64, feats, hist);
    if prof {
        PROF_X86_DECODE.fetch_add(
            host_tsc().wrapping_sub(dt0),
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    let d = match d {
        Ok(d) => d,
        Err(e) => {
            // decode が失敗したときだけ、それが命令フェッチの page fault かを
            // 確かめる。先頭バイトが Fetch 権限で読めないなら実行不能で、実機では
            // instruction-fetch page fault（#PF）になる。decode_x86 はこれを
            // Unimplemented として返すため、ここで例外経路（Linux では SIGSEGV）へ流す。
            // 失敗時にだけ走るのでホットパスに読み出しは足さない。
            let mut probe = [0u8; 1];
            if env
                .backend
                .mem
                .read(VirtAddr(pc), &mut probe, acc_fetch())
                .is_err()
            {
                let r: Result<(), InterpExit> =
                    Err(InterpExit::Exception(polyisa_sem::GuestException {
                        kind: ExceptionKind::PageFault,
                        code: 0,
                        addr: Some(pc),
                        in_delay_slot: false,
                    }));
                return x86_post_step(env, sys, pc as u32, 0, 0, r, hist);
            }
            return Err(e);
        }
    };
    let DecodedX86 {
        insn,
        word,
        nbytes,
        off,
        rex,
        has66,
        has_f2,
        rep,
        has_fs,
        has_gs,
    } = d;
    // REX 拡張は reg/rm/SIB 抽出で対応済み (R/R/B/X)。W は rex_w で切替。
    let _ = rex;
    // FS/GS 上書きの有無とベース。dispatch 側でセグメント相対アドレッシングに使う。
    // i386 musl は GS (TLS)、x86-64 は FS を使う。ベースは CPU 状態の
    // セグメントベースレジスタを読む（arch_prctl / set_thread_area が書く）。
    let fs = has_fs.then(|| env.backend.get(sem::fs_base_ref()));
    let seg = fs.or(has_gs.then(|| env.backend.get(sem::gs_base_ref())));
    let eip = pc as u32;
    // 意味論が分岐を取ると backend.ctrl に Jump が残る（取らなければ
    // Fallthrough）。eip 等値での判定は自己ループで誤るため使わない。
    let r = env.step(|b| {
        dispatch(
            b, insn, eip, word, nbytes, off, is64, rex, has66, has_f2, rep, seg,
        )
    });
    x86_post_step(env, sys, eip, nbytes, word, r, hist)
}

/// `env.step` の結果を `Outcome` に仕立てる後処理。分岐がなければ
/// eip を命令長分進め、Trap は `sys` に委譲する。
fn x86_post_step(
    env: &mut BareEnv,
    sys: &mut dyn TrapHandler,
    eip: u32,
    nbytes: u64,
    word: u128,
    r: Result<(), InterpExit>,
    hist: &mut std::collections::VecDeque<(u32, String)>,
) -> Result<(), Outcome> {
    use polyisa_engine::interp::Ctrl;
    match r {
        Ok(()) => match env.backend.ctrl {
            Ctrl::Jump(_) => {}
            Ctrl::Fallthrough => {
                env.backend.set(
                    polyisa_guest_x86::sem::eip_ref(),
                    eip.wrapping_add(nbytes as u32),
                );
            }
        },
        Err(InterpExit::Exception(e)) if e.kind == ExceptionKind::Trap => {
            match sys.handle_trap(env, e.code as u32) {
                TrapOutcome::Handled => {
                    // ハンドラが eip を動かさなければ次の命令へ進む。
                    if eip_of(env) == eip {
                        env.backend.set(
                            polyisa_guest_x86::sem::eip_ref(),
                            eip.wrapping_add(nbytes as u32),
                        );
                    }
                }
                TrapOutcome::Exit(code) => {
                    if !sys.take_exit(env, code) {
                        return Err(Outcome::Exit(u64::from(sys.final_exit_code(code))));
                    }
                }
                TrapOutcome::Blocked => {
                    if !sys.on_block(env) {
                        return Err(Outcome::Deadlock);
                    }
                }
                TrapOutcome::Unimplemented => {
                    return Err(Outcome::Unimplemented {
                        pc: u64::from(eip),
                        word,
                    });
                }
            }
        }
        // #DE/#UD/#PF 等の CPU 例外は OS パーソナリティへ渡し、
        // Linux では同期シグナルへ変換する。ハンドラがない、または
        // 処理できなければ従来どおり VM 境界で止める。
        Err(InterpExit::Exception(e)) => match sys.handle_exception(env, e) {
            TrapOutcome::Handled => {}
            TrapOutcome::Exit(code) => {
                if !sys.take_exit(env, code) {
                    return Err(Outcome::Exit(u64::from(sys.final_exit_code(code))));
                }
            }
            TrapOutcome::Blocked => {
                if !sys.on_block(env) {
                    return Err(Outcome::Deadlock);
                }
            }
            TrapOutcome::Unimplemented => {
                return Err(Outcome::Unimplemented {
                    pc: u64::from(eip),
                    word,
                });
            }
        },
        Err(ex) => {
            if flag_hist() {
                for (e, i) in hist.iter() {
                    eprintln!("hist {e:#x} {i}");
                }
                eprintln!("hist exit {ex:?}");
                for r in 0..8u8 {
                    let g = polyisa_guest_x86::sem::Gpr(r);
                    eprintln!("  r{r} = {:#x}", env.backend.get(g.state()));
                }
            }
            return Err(Outcome::Unimplemented {
                pc: u64::from(eip),
                word,
            });
        }
    }
    if x86_prof() {
        let t0 = host_tsc();
        sys.after_step(env);
        PROF_X86_AFTERSTEP.fetch_add(
            host_tsc().wrapping_sub(t0),
            core::sync::atomic::Ordering::Relaxed,
        );
    } else {
        sys.after_step(env);
    }
    if let Some(code) = sys.take_async_exit()
        && !sys.take_exit(env, code)
    {
        return Err(Outcome::Exit(u64::from(code)));
    }
    Ok(())
}

/// 診断：POLYISA_DIVPROBE=<hex pc> で、その pc 実行時に fs ベースと
/// GPR を stderr に出す（interp/jit 両経路で呼ばれる）。tcache divergence
/// の切り分け用。state バイト列から直接読むので &mut 不要。
pub(super) fn divprobe(env: &BareEnv, pc: u64) {
    use std::sync::OnceLock;
    static TGT: OnceLock<Option<u64>> = OnceLock::new();
    let tgt = *TGT.get_or_init(|| {
        std::env::var("POLYISA_DIVPROBE")
            .ok()
            .and_then(|v| u64::from_str_radix(v.trim_start_matches("0x"), 16).ok())
    });
    if Some(pc) != tgt {
        return;
    }
    let rd = |r: u8| {
        let at = sem::Gpr(r).state().offset();
        u64::from_le_bytes(env.backend.state[at..at + 8].try_into().unwrap_or([0; 8]))
    };
    let at = sem::fs_base_ref().offset();
    let fs = u64::from_le_bytes(env.backend.state[at..at + 8].try_into().unwrap_or([0; 8]));
    // 分岐命令での全 GPR を 1 行で出力し、interp/jit のレジスタ状態を比較する。
    // 制御フロー target の上位ビット欠落によるレジスタ破壊を捕捉するのが目的。
    let mut s = String::new();
    for r in 0..16u8 {
        s.push_str(&format!("r{r}={:#x} ", rd(r)));
    }
    // 命令バイトも最大 15B 読んで逆アセンブルできるようにする（メモリは同一なので
    // 一度分かればよい）。
    let mut ib = [0u8; 15];
    let nb = env
        .backend
        .mem
        .read(VirtAddr(pc), &mut ib, acc_fetch())
        .map(|()| {
            ib.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join("")
        })
        .unwrap_or_else(|_| "?".to_string());
    eprintln!("divprobe pc={pc:#x} fs={fs:#x} bytes={nb} {s}");
}

/// 命令トレース（POLYISA_INSN_TRACE=path）。pc を u64 LE で連続して書く。
/// legacy インタプリタと JIT（MAX_INSNS=1）で同じ系列を吐かせ、
/// divergence の最初点を diff で特定する診断基盤。
pub(super) fn trace_insn(pc: u64) {
    use std::cell::RefCell;
    use std::io::Write;
    thread_local! {
        static F: RefCell<Option<Option<std::fs::File>>> = const { RefCell::new(None) };
    }
    F.with(|f| {
        let mut g = f.borrow_mut();
        if g.is_none() {
            *g = Some(
                std::env::var_os("POLYISA_INSN_TRACE")
                    .map(|p| std::fs::File::create(p).expect("trace file")),
            );
        }
        if let Some(Some(file)) = g.as_mut() {
            let _ = file.write_all(&pc.to_le_bytes());
        }
    });
}

/// /proc/self/status の VmHWM（ピーク RSS）。linux ホスト以外は None。
pub(super) fn peak_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmHWM:") {
            let kb: u64 = rest.trim().strip_suffix("kB")?.trim().parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// `polyisa_jit::host_tsc` の別名（unsafe を cli に持ち込まない）。
#[inline]
pub(super) fn host_tsc() -> u64 {
    polyisa_jit::host_tsc()
}
