// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86-64 ブロックコード生成器の骨格（プロローグ・制御・値キャッシュ）である。

use polyisa_ir::{BinOp, Ext, Id, Inst, Recorded, UnOp, Wid};

use super::analysis::{ScanTabs, op_has_rt_call, scan_escape, slot};
use super::emit::Em;
use super::flag_fuse::FusedBr;
use super::{
    R8, R9, R12, R13, R14, R15, RAX, RBP, RBX, RCX, RDI, RDX, RSI, RSP, SCRATCH, VALS,
    mem_fast_enabled,
};
use crate::ctx::RtCtx;
use crate::rt;

/// コード生成の状態。
pub(super) struct Gen<'a> {
    pub(super) e: Em,
    pub(super) rec: &'a Recorded,
    /// ((off, w), 固定レジスタ)。番号順に r12.. を割り当てる。
    pub(super) cache: Vec<((u32, Wid), u8)>,
    /// 固定レジスタに書かれた（戻す必要がある）もの。
    pub(super) dirty: [bool; 4],
    /// エピローグへ飛ぶジャンプの位置。
    pub(super) epi: Vec<usize>,
    /// フレームサイズ。
    pub(super) frame: i32,
    /// 値レジスタキャッシュ。write-through なのでスロットは常に
    /// 正しく、これは読み出しの省略だけに使う。SSA で値は再定義
    /// されないので、レジスタが上書きされない限り有効。
    pub(super) vreg: Vec<Option<u8>>,
    /// レジスタ→そのレジスタを保持する値の連結リスト頭。
    /// 値に別名（Ext の再利用などで同じレジスタを指す値）が
    /// ありうるので 1 本とは限らない。vclobber を常駐値分だけに
    /// するためのもので、emission 結果には影響しない。
    pub(super) rhead: [u32; 16],
    /// 値→同じレジスタを保持する次の値（rhead のチェイン）。
    pub(super) vnext: Vec<u32>,
    /// 定数値の写像。Const op で定義される値は被演算子として
    /// メモリやレジスタを介さず即値で使える。
    pub(super) kmap: Vec<Option<u128>>,
    /// 値ごとの使用回数。複数回使われる値は永続レジスタに載せる。
    pub(super) uses: Vec<u32>,
    /// 永続レジスタの round-robin 指針。
    pub(super) prot: usize,
    /// 値ごとの最終使用位置。
    pub(super) lastuse: Vec<u32>,
    /// いま生成している op の位置（トップレベル番号）。
    pub(super) pos: u32,
    /// If 本体のネスト深さ。ネスト内では pos が衝突するので
    /// 破壊的 emission をしない。
    pub(super) depth: u32,
    /// 破壊的 emission の可否（POLYISA_JIT_NODESTRUCT で off）。
    pub(super) destruct: bool,
    /// 記録: スロットが読まれた値（キャッシュミス・メモリ被演算子・
    /// 非 aware 経路の読み出し）。`track` のときだけ確保する。
    pub(super) slotread: Vec<bool>,
    /// 静的エスケープ解析: aware な Bin の被演算子以外で使われる値。
    /// エスケープした値はスロットが通信路なのでストアを消せない。
    pub(super) escaped: Vec<bool>,
    /// clobber を `rhead` ではなく `vreg` 全走査で行う。
    /// deadstore 計画の照合用オラクル（`deadstore_by_emission`）が
    /// `Sim` の連結リストとは別実装として意味論を交差検査する
    /// ためのもの。普通の生成経路では false。
    pub(super) naive: bool,
    /// `dead_scan` の除去計画。立っている値のストアを消す。
    pub(super) deadstore: Option<Vec<bool>>,
    /// 機械連結対応の共通 ABI で生成するか。立つと push/pop が
    /// 常に 6 個、epilogue は chain_sp 復元、Next 出口は hook 呼び出し。
    pub(super) chain: bool,
    /// chain entry（entry1）のオフセット。0=連結非対応。
    pub(super) chain_off: u32,
    /// 末端 If の方向別サイト化: Some((taken_pc, fall_pc))。
    /// 両方向の pc が静的既知のとき、ctrl スロットを介さずに
    /// 腕ごとの遅延パッチサイトを立てる。
    pub(super) tail2: Option<(u64, u64)>,
    /// FlagsX86→抽出連鎖→分岐 の融合計画。`fuse_skip` が立つ位置の
    /// op（抽出連鎖の純粋 op）は発行しない。`fuse_br[pos]` が
    /// `Some` なら If/Branch を host flag-set + jcc にする。
    pub(super) fuse_skip: Vec<bool>,
    pub(super) fuse_br: Vec<Option<FusedBr>>,
}

/// 遷移先 pc の材料。`Slot` は [rsp+0] の合流 ctrl、`Imm` は
/// 静的既知の値（末端 If の方向別サイト）。
#[derive(Clone, Copy)]
pub(super) enum CtrlSrc {
    Slot,
    Imm(u64),
}

/// `POLYISA_JIT_NOCHAIN2`: 末端 If の方向別サイト化を止める
/// （全ブロックが合流点 ctrl を読む単一サイトに戻る）。
pub(crate) fn chain2_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_NOCHAIN2").is_none())
}

/// `POLYISA_JIT_NORAN`: サイトの `chain_ran` RMW を発行しない。
/// 統計専用のカウンタなので `mc_ran`/`avg_len` は hook 分だけを
/// 数えるようになる（機能を殺す診断用の殺しスイッチではない）。
pub(crate) fn ran_stats_enabled() -> bool {
    static V: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var_os("POLYISA_JIT_NORAN").is_none())
}

/// 腕の末尾の `Jump` を取り除く（方向別サイトが pc を即値で担う
/// ので [rsp+0] への書き戻し自体が不要になる）。
pub(super) fn strip_jump(ops: &[Inst]) -> &[Inst] {
    match ops.last() {
        Some(Inst::Jump { .. }) => &ops[..ops.len() - 1],
        _ => ops,
    }
}

/// `If` の腕の出口 pc: 末尾が `Jump{konst}` ならその定数、ctrl を
/// 書かない腕は上位（= `fall`）を継ぐ。それ以外は静的に決まらない。
pub(super) fn arm_pc(ops: &[Inst], kmap: &[Option<u128>], wids: &[Wid], fall: u64) -> Option<u64> {
    match ops.last() {
        Some(Inst::Jump { v }) => {
            let w = *wids.get(*v as usize)?;
            if w == Wid::W128 {
                return None;
            }
            // `Jump` の引数の定義は SSA の支配関係上、(a) `If` より前の
            // 上位 op（`kmap` がカバー）か (b) 同じ腕内の先行 op のみ。
            // x86 sem は前者、腕内に Const を置く構成もあるので両方見る。
            let k = kmap.get(*v as usize).copied().flatten().or_else(|| {
                ops[..ops.len() - 1].iter().find_map(|i| match i {
                    Inst::Const { d, v: k, .. } if *d == *v => Some(*k),
                    _ => None,
                })
            })?;
            Some((k & w.mask()) as u64)
        }
        _ if !ops.iter().any(Inst::has_flow) => Some(fall),
        _ => None,
    }
}

/// ブロック末尾が「両方向の pc が静的既知の条件分岐」なら
/// (taken_pc, fall_pc) を返す。方向別に遅延パッチサイトを 2 本
/// 立て、第2方向も直跳び hit にするための判定。末端 If 以外に
/// ctrl を書く op が残っていると合流値が不確定になるので対象外
/// （各腕が末尾 `Jump{konst}` で上書きする分には腕内の中間的な
/// Jump は許す）。
pub(super) fn two_site_pcs(rec: &Recorded, kmap: &[Option<u128>]) -> Option<(u64, u64)> {
    let ops = &rec.ir.ops;
    let Some(Inst::If { t, f, .. }) = ops.last() else {
        return None;
    };
    if ops[..ops.len() - 1].iter().any(Inst::has_flow) {
        return None;
    }
    let tp = arm_pc(t, kmap, &rec.ir.wids, rec.fall)?;
    let fp = arm_pc(f, kmap, &rec.ir.wids, rec.fall)?;
    // 両方向が同じ pc なら方向別にする意味がなく、サイト 1 本のままが得。
    (tp != fp).then_some((tp, fp))
}

/// `rt_call` の引数。
#[derive(Clone, Copy)]
pub(super) enum Arg {
    /// 定数。
    Imm(u64),
    /// 値スロットの番地。
    Ptr(Id),
    /// 値スロットの `u64` の値。
    Val(Id),
    /// 値スロットの `u8` の値。
    Val8(Id),
    /// スクラッチ領域の番地。
    Scratch,
}

impl Gen<'_> {
    /// `track` を立てると `slotread`/`escaped` を記録する
    /// （emission シミュレーションによる deadstore 計画用）。
    /// パス 2 の通常生成では不要なので空のままにする。
    pub(super) fn new(rec: &Recorded, t: ScanTabs, track: bool) -> Gen<'_> {
        let n = rec.ir.wids.len();
        Gen {
            e: Em::new(),
            rec,
            cache: t.cache,
            dirty: [false; 4],
            epi: Vec::new(),
            frame: 0,
            vreg: vec![None; n],
            rhead: [u32::MAX; 16],
            vnext: vec![u32::MAX; n],
            kmap: t.kmap,
            uses: t.uses,
            prot: 0,
            lastuse: t.lastuse,
            pos: 0,
            depth: 0,
            destruct: std::env::var_os("POLYISA_JIT_NODESTRUCT").is_none(),
            slotread: if track { vec![false; n] } else { Vec::new() },
            escaped: if track {
                scan_escape(&rec.ir)
            } else {
                Vec::new()
            },
            naive: false,
            deadstore: None,
            chain: false,
            chain_off: 0,
            tail2: None,
            fuse_skip: Vec::new(),
            fuse_br: Vec::new(),
        }
    }

    pub(super) fn build(&mut self) -> Vec<u8> {
        let nvals = self.rec.ir.wids.len() as i32;
        // 呼び出し規約の整列（呼び出し時点で rsp ≡ 8 mod 16）に合わせる。
        self.frame = ((VALS + 16 * nvals + 15) & !15) + 8;
        // プロローグ。callee-saved を退避し ctx/state を rbx/rbp に。
        self.e.push(RBX);
        self.e.push(RBP);
        // r12-r15 はフィールドキャッシュ専用。キャッシュが無い
        // ブロックでは退避自体を省く。連結対応では push/pop を chain
        // 頭と末端で一致させる必要があるため常に退避する。
        let use_hi = !self.cache.is_empty() || self.chain;
        if use_hi {
            self.e.push(R12);
            self.e.push(R13);
            self.e.push(R14);
            self.e.push(R15);
        }
        self.e.mov_rr(RBX, RDI);
        self.e.mov_rm(RBP, RBX, coff!(state));
        if self.chain {
            // 連結中は entry1 がこれらを読み飛ばすため、復元に要る
            // 情報を ctx に公開する。chain_sp は push 直後の値。
            self.e.mov_mr(RBX, coff!(chain_sp), RSP);
            self.st_ctx_imm(coff!(chain_frame), u64::from(self.frame as u32));
        }
        self.sub_rsp();
        // chain entry: rbx=ctx・rbp=state・フレーム確保済みで入れる
        // 入口。chain 頭が push したレジスタはそのまま使い回す。
        self.chain_off = u32::try_from(self.e.pos()).unwrap_or(0) * u32::from(self.chain);
        // 末端 If が両方向とも静的 pc（方向別サイト化の対象）なら、
        // サイトが pc を即値で担うので ctrl スロットの読み手が残らず、
        // 初期化ごと省ける（chain entry で毎回通る 2 命令）。
        self.tail2 = if self.chain && chain2_enabled() {
            two_site_pcs(self.rec, &self.kmap)
        } else {
            None
        };
        if self.tail2.is_none() {
            // ctrl = fall
            self.e.mov_ri(RAX, self.rec.fall);
            self.e.mov_mr(RSP, 0, RAX);
        }
        // キャッシュしたフィールドをレジスタへ読む。
        for ((off, w), r) in self.cache.clone() {
            self.e.load(r, RBP, off as i32, w, false);
        }
        let armed2 = self.tail2.is_some();
        let ops = self.rec.ir.ops.clone();
        self.gen_ops(&ops);
        // フォールスルー出口。pc = ctrl, next = ctrl, code = 0。
        if self.chain {
            // 機械連結: dirty フィールドを state へ戻し（連結先が
            // r12-r15 を自前のフィールドで読み直すため）、遅延パッチ
            // サイトへ入る。サイトは hook が一度解決した遷移を
            // (ctrl,epoch) 検査つきの直跳びに張り替え、検査が合わ
            // なければ hook 経路（従来の完全鍵 lookup）へ落ちる。
            // 末端 If を二サイト化したブロックでは出口が腕内に
            // 済んでおり、ここへ来るのは合流点 ctrl を読む形だけ。
            if armed2 {
                assert!(
                    self.tail2.is_none(),
                    "末端 If の二サイト化が消費されなかった (entry={:#x})",
                    self.rec.entry
                );
            } else {
                self.emit_tail(CtrlSrc::Slot);
            }
        } else {
            self.e.mov_rm(RAX, RSP, 0);
            self.e.mov_mr(RBX, coff!(pc), RAX);
            self.e.mov_mr(RBX, coff!(next), RAX);
            self.e.mov_ri(RAX, 0);
            self.e.mov_mr(RBX, coff!(code), RAX);
        }
        // エピローグ。汚れた固定レジスタを状態へ戻す。
        let epi = self.e.pos();
        for p in core::mem::take(&mut self.epi) {
            self.e.patch_to(p, epi);
        }
        for (i, ((off, w), r)) in self.cache.clone().iter().enumerate() {
            if self.dirty[i] {
                self.e.store(RBP, *off as i32, *r, *w);
            }
        }
        if self.chain {
            // 連結中はフレームが chain 頭のものなので、自前の
            // frame ではなく退避した rsp へ戻る。
            self.e.mov_rm(RSP, RBX, coff!(chain_sp));
        } else {
            self.add_rsp();
        }
        if use_hi {
            self.e.pop(R15);
            self.e.pop(R14);
            self.e.pop(R13);
            self.e.pop(R12);
        }
        self.e.pop(RBP);
        self.e.pop(RBX);
        self.e.ret();
        core::mem::take(&mut self.e.c)
    }

    pub(super) fn sub_rsp(&mut self) {
        // sub rsp, imm32（81 /5）。
        self.e.rex(true, 5, RSP);
        self.e.u8(0x81);
        self.e.u8(0xC0 | 5 << 3 | RSP);
        self.e.i32(self.frame);
    }
    pub(super) fn add_rsp(&mut self) {
        // add rsp, imm32（81 /0）。
        self.e.rex(true, 0, RSP);
        self.e.u8(0x81);
        self.e.u8(0xC0 | RSP);
        self.e.i32(self.frame);
    }

    /// `off` の `u64` を `[rbx+off]` へ書く。
    pub(super) fn st_ctx_imm(&mut self, off: i32, v: u64) {
        if let Ok(v32) = i32::try_from(v as i64)
            && i64::from(v32) == v as i64
        {
            self.e.st_imm32(RBX, off, v32);
        } else {
            self.e.mov_ri(RAX, v);
            self.e.mov_mr(RBX, off, RAX);
        }
    }

    /// 遅延パッチサイト本体（検査 + RMW + TGT 間接 jmp + データ 5 語）。
    /// 入力: RAX = 遷移先 pc（EXP 検査が比較する）。
    /// 戻り値は (サイト先頭, miss へ飛ぶ jcc, hook へ飛ぶ jcc)。
    /// レイアウトは `ctx::chain_site` の固定オフセットに合わせる
    /// （`chain_lookup` がオフセット直書きで張り替える）。
    pub(super) fn emit_site(&mut self) -> (usize, [usize; 2], [usize; 3]) {
        use crate::ctx::chain_site as s;
        let site = self.e.pos();
        self.e.cmp8_m32(RBX, coff!(invalidate));
        let miss1 = self.e.jcc(0x5); // jnz: 破棄要求が残っている
        let r_exp = self.e.cmp_rip(RAX);
        let hook1 = self.e.jcc(0x5); // jne: 未パッチ/多形態の別先
        self.e.mov_rm32d(RDX, RBX, coff!(chain_epoch));
        let r_epo = self.e.cmp_rip(RDX);
        let hook2 = self.e.jcc(0x5); // jne: エポックが古い（invalidate 等）
        self.e.mov_rm32d(RDX, RBX, coff!(chain_frame));
        let r_req = self.e.cmp_rip(RDX);
        let hook3 = self.e.jcc(0x2); // jb: フレームが足りない
        self.e.mov_rm32d(RDX, RBX, coff!(chain_insns));
        self.e.alu_rm32d(0x3B, RDX, RBX, coff!(chain_budget));
        let miss2 = self.e.jcc(0x3); // jae: 量子を使い切った
        let p_insns = self.e.add_mi32(RBX, coff!(chain_insns), 0);
        if ran_stats_enabled() {
            self.e.add_mi32(RBX, coff!(chain_ran), 1);
        } else {
            // サイト配置（後続の EXP 以降のオフセット）を変えないため
            // `add [rbx+chain_ran],1` と同じ 11 バイトの NOP を敷く。
            // 66 66 66 0f 1f 84 00 00000000 = nop dword [rax+rax]。
            self.e
                .c
                .extend_from_slice(&[0x66, 0x66, 0x66, 0x0F, 0x1F, 0x84, 0, 0, 0, 0, 0]);
        }
        let r_tgt = self.e.jmp_rip();
        debug_assert_eq!(p_insns - site, s::INSNS);
        let exp = self.e.pos();
        debug_assert_eq!(exp - site, s::EXP);
        self.e.u64(0); // EXP
        debug_assert_eq!(self.e.pos() - site, s::EPO);
        self.e.u64(0); // EPO
        debug_assert_eq!(self.e.pos() - site, s::REQ);
        self.e.u64(0); // REQ
        debug_assert_eq!(self.e.pos() - site, s::TGT);
        self.e.u64(0); // TGT
        debug_assert_eq!(self.e.pos() - site, s::CNT);
        self.e.u64(0); // CNT
        debug_assert_eq!(self.e.pos() - site, s::LEN);
        // サイト内の rip-relative 参照をデータフィールドへ向ける。
        self.e.patch_to(r_exp, exp);
        self.e.patch_to(r_epo, exp + 8);
        self.e.patch_to(r_req, exp + 16);
        self.e.patch_to(r_tgt, exp + 24);
        (site, [miss1, miss2], [hook1, hook2, hook3])
    }

    /// 機械連結の出口一式: dirty write-back → RAX=pc → サイト →
    /// hook 呼出 → miss 退路（pc/next/code を書いてリターンへ）。
    /// `src` は遷移先 pc の材料: `Slot` は [rsp+0] の合流 ctrl、
    /// `Imm` は静的既知の値（方向別サイト）。
    /// 呼び出し後もコードは続く（miss が直後に落ちる）ので、腕の中で
    /// 使う場合は呼び出し側がエピローグへの jmp を足す。
    pub(super) fn emit_tail(&mut self, src: CtrlSrc) {
        // dirty フィールドを state へ戻す。
        for (i, ((off, w), r)) in self.cache.clone().iter().enumerate() {
            if self.dirty[i] {
                self.e.store(RBP, *off as i32, *r, *w);
            }
        }
        match src {
            CtrlSrc::Slot => self.e.mov_rm(RAX, RSP, 0),
            CtrlSrc::Imm(p) => self.e.mov_ri(RAX, p),
        }
        let (site, misses, hooks) = self.emit_site();
        // hook 経路: 未解決・検査不一致は従来どおり hook を呼ぶ。
        // hook は site と src_entry を手がかりに遅延パッチを試みる。
        let hook = self.e.pos();
        self.e.mov_rm(RAX, RBX, coff!(chain_hook));
        self.e.test_rr(RAX, RAX);
        let miss3 = self.e.jcc(0x4); // jz: hook なし
        self.e.mov_rr(RDI, RBX);
        match src {
            CtrlSrc::Slot => self.e.mov_rm(RSI, RSP, 0),
            CtrlSrc::Imm(p) => self.e.mov_ri(RSI, p),
        }
        let r_site = self.e.lea_rip(RDX);
        self.e.mov_ri(RCX, self.rec.entry);
        self.e.call_rax();
        self.e.test_rr(RAX, RAX);
        let miss4 = self.e.jcc(0x4); // jz: 連結不可
        self.e.jmp_rax();
        self.e.patch_to(r_site, site);
        // miss 退路: pc = ctrl, next = ctrl, code = 0。pc ストアは
        // hit が読まないので退路側だけに置く（hook は自ら ctx.pc を
        // 書くので hook 経路は二重に書くだけで結果は同じ）。
        let miss = self.e.pos();
        for p in misses {
            self.e.patch_to(p, miss);
        }
        self.e.patch_to(miss3, miss);
        self.e.patch_to(miss4, miss);
        for p in hooks {
            self.e.patch_to(p, hook);
        }
        match src {
            CtrlSrc::Slot => self.e.mov_rm(RAX, RSP, 0),
            CtrlSrc::Imm(p) => self.e.mov_ri(RAX, p),
        }
        self.e.mov_mr(RBX, coff!(pc), RAX);
        self.e.mov_mr(RBX, coff!(next), RAX);
        self.e.mov_ri(RAX, 0);
        self.e.mov_mr(RBX, coff!(code), RAX);
    }

    /// 例外出口のコード。`write_exc` と同じ内容を焼き込む。
    pub(super) fn exit_stub(&mut self, e: polyisa_sem::GuestException, pc: u64, next: u64) {
        let kind = match e.kind {
            polyisa_sem::ExceptionKind::Undefined => 0,
            polyisa_sem::ExceptionKind::PageFault => 1,
            polyisa_sem::ExceptionKind::Align => 2,
            polyisa_sem::ExceptionKind::DivZero => 3,
            polyisa_sem::ExceptionKind::Fp => 4,
            polyisa_sem::ExceptionKind::Break => 5,
            polyisa_sem::ExceptionKind::Trap => 6,
            polyisa_sem::ExceptionKind::Protection => 7,
        };
        self.st_ctx_imm(coff!(exc_kind), kind);
        self.st_ctx_imm(coff!(exc_code), e.code);
        let flags = u64::from(e.addr.is_some()) | (u64::from(e.in_delay_slot) << 1);
        self.st_ctx_imm(coff!(exc_flags), flags);
        self.st_ctx_imm(coff!(exc_addr), e.addr.unwrap_or(0));
        self.st_ctx_imm(coff!(pc), pc);
        self.st_ctx_imm(coff!(next), next);
        self.st_ctx_imm(coff!(code), 1);
        let p = self.e.jmp();
        self.epi.push(p);
    }

    /// 未実装出口。
    pub(super) fn unimpl_stub(&mut self, pc: u64) {
        self.st_ctx_imm(coff!(pc), pc);
        self.st_ctx_imm(coff!(next), pc);
        self.st_ctx_imm(coff!(code), 2);
        let p = self.e.jmp();
        self.epi.push(p);
    }

    /// ヘルパー呼び出しの後のフォールト検査。`rax != 0` で例外出口へ。
    pub(super) fn fault_check(&mut self, pc: u64, next: u64) {
        self.e.test_rr(RAX, RAX);
        let ok = self.e.jcc(0x4); // jz -> ok
        // code は fault() が例外の種別に応じて書く。ここで上書きすると
        // Unimpl が Raise に潰れる。
        self.st_ctx_imm(coff!(pc), pc);
        self.st_ctx_imm(coff!(next), next);
        let p = self.e.jmp();
        self.epi.push(p);
        self.e.patch(ok);
    }

    /// 実行時関数を呼ぶ。`rdi` = ctx のあと `args` の順。
    /// — 規約: guest の写像・TLB・DIRECT_W を変えうる mem 系
    /// helper(rt_load/rt_store/rt_probe/rt_cmpx/rt_ldres/rt_stcond)は
    /// 必ず `rt_call_mem` で呼ぶこと。rt_call で呼ぶとページキャッシュの
    /// stale delta が残る(M5 レビュー指摘)。
    pub(super) fn rt_call(&mut self, f: *const (), args: &[Arg]) {
        const REGS: [u8; 5] = [RSI, RDX, RCX, R8, R9];
        self.e.mov_rr(RDI, RBX);
        for (i, a) in args.iter().enumerate() {
            match *a {
                Arg::Imm(v) => self.e.mov_ri(REGS[i], v),
                Arg::Ptr(id) => self.e.lea(REGS[i], RSP, slot(id)),
                Arg::Val(id) => {
                    // スロット上位の stale ゴミを読まないよう id の幅で
                    // zero-extend して読む。W64 なら従来どおり 8 バイト。
                    let w = self.rec.ir.wids[id as usize];
                    self.e.load(REGS[i], RSP, slot(id), w, false);
                }
                Arg::Val8(id) => self.e.movzx8(REGS[i], RSP, slot(id)),
                Arg::Scratch => self.e.lea(REGS[i], RSP, SCRATCH),
            }
        }
        self.e.mov_ri(RAX, f as u64);
        self.e.call_rax();
    }

    /// `Set` の書き込み先。値は rax に用意済み。
    /// フィールドレジスタの幅を守るコピー。W32 は 32 ビット mov で
    /// 上位をゼロに正準化する（エイリアスの読み手が幅をまたぐため）。
    pub(super) fn mov_w(&mut self, dst: u8, src: u8, w: Wid) {
        if w == Wid::W64 {
            self.e.mov_rr(dst, src);
        } else {
            self.e.mov_rr32(dst, src);
        }
    }
    pub(super) fn set_field(&mut self, off: u32, w: Wid, rsrc: u8) {
        match self.cache.iter().position(|(f, _)| *f == (off, w)) {
            Some(i) => {
                self.dirty[i] = true;
                let r = self.cache[i].1;
                if rsrc != r {
                    self.mov_w(r, rsrc, w);
                }
                // フィールドレジスタをエイリアスしている値は古い
                // ままになるので落とす（スロットは write-through で
                // 正しい）。
                self.vclobber(r);
            }
            None => {
                self.e.store(RBP, off as i32, rsrc, w);
            }
        }
    }

    /// `Get` の読み出し。結果は rax。
    pub(super) fn get_field(&mut self, off: u32, w: Wid) {
        match self.cache.iter().find(|(f, _)| *f == (off, w)) {
            Some(&(_, r)) => {
                self.e.mov_rr(RAX, r);
            }
            None => {
                self.e.load(RAX, RBP, off as i32, w, false);
            }
        }
    }

    pub(super) fn gen_ops(&mut self, ops: &[Inst]) {
        self.depth += 1;
        for (pos, i) in ops.iter().enumerate() {
            self.pos = pos as u32;
            // 融合で発行を省く抽出連鎖の op（トップレベル位置のみ）。
            // If 腕内の pos はトップレベルと衝突するので depth==1 に限る。
            if self.depth == 1 && self.fuse_skip.get(pos).copied().unwrap_or(false) {
                continue;
            }
            // キャッシュ対応は Bin の inline 算術だけ。それ以外は
            // レジスタを黙って使うので先に落とす（write-through なので
            // 落とすだけで正しさは保たれる）。
            let aware = matches!(
                i,
                Inst::Bin {
                    op: BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor,
                    w,
                    ..
                } if matches!(*w, Wid::W32 | Wid::W64)
            ) || matches!(
                i,
                Inst::Cmp { w, .. } | Inst::Sel { w, .. } if matches!(*w, Wid::W32 | Wid::W64)
            );
            if !aware {
                match i {
                    Inst::Const { .. } => self.vclobber(RAX),
                    // Get/Set は aware: キャッシュ利用時はレジスタを
                    // 壊さず、壊す経路では個別に vclobber する。
                    Inst::Get { .. } | Inst::Set { .. } => {}
                    _ => {
                        for r in [RAX, RCX, RDX] {
                            self.vclobber(r);
                        }
                        if op_has_rt_call(i) {
                            self.vflush();
                        }
                    }
                }
            }
            self.gen_inst(i);
        }
        self.depth -= 1;
    }

    pub(super) fn gen_inst(&mut self, i: &Inst) {
        match *i {
            Inst::Const { d, w, v } => {
                if w == Wid::W128 {
                    self.e.mov_ri(RAX, v as u64);
                    self.e.mov_mr(RSP, slot(d), RAX);
                    self.e.mov_ri(RAX, (v >> 64) as u64);
                    self.e.mov_mr(RSP, slot(d) + 8, RAX);
                } else {
                    let v = v & w.mask();
                    if let Ok(v32) = i32::try_from(v as i64)
                        && i64::from(v32) == v as i64
                    {
                        self.e.st_imm32(RSP, slot(d), v32);
                    } else {
                        self.e.mov_ri(RAX, v as u64);
                        self.e.mov_mr(RSP, slot(d), RAX);
                    }
                }
            }
            Inst::Get { d, off, w } => {
                if w == Wid::W128 {
                    // 128bit は 2 回に分けて動かす。
                    self.e.mov_rm(RAX, RBP, off as i32);
                    self.e.mov_mr(RSP, slot(d), RAX);
                    self.e.mov_rm(RAX, RBP, off as i32 + 8);
                    self.e.mov_mr(RSP, slot(d) + 8, RAX);
                    self.vclobber(RAX);
                } else if std::env::var_os("POLYISA_JIT_GETALIAS").is_some()
                    && let Some(&(_, fr)) = self.cache.iter().find(|(f, _)| *f == (off, w))
                {
                    // フィールドキャッシュに載っている: コピーせず
                    // フィールドレジスタにエイリアスする。r12-r15 は
                    // スクラッチ対象外なので追い出されず、Set での
                    // 上書き時は set_field が vclobber で落とす。
                    // write-through のストアでスロットは常に正しい。
                    let dead = self
                        .deadstore
                        .as_ref()
                        .is_some_and(|ds| ds.get(d as usize).copied().unwrap_or(false));
                    if !dead {
                        self.e.store(RSP, slot(d), fr, w);
                    }
                    self.vreg[d as usize] = Some(fr);
                    self.track(d, fr);
                } else {
                    self.get_field(off, w);
                    self.vclobber(RAX);
                    self.e.vstore(d, RAX, w);
                }
            }
            Inst::Set { off, w, v } => {
                if w == Wid::W128 {
                    self.e.mov_rm(RAX, RSP, slot(v));
                    self.e.mov_mr(RBP, off as i32, RAX);
                    self.e.mov_rm(RAX, RSP, slot(v) + 8);
                    self.e.mov_mr(RBP, off as i32 + 8, RAX);
                    self.vclobber(RAX);
                } else {
                    // cload で任意レジスタから直接書く。キャッシュ
                    // ミスでは slotread が立つ。
                    let rv = self.cload(RAX, v, w);
                    self.set_field(off, w, rv);
                }
            }
            Inst::GetIx {
                d,
                base,
                stride,
                ix,
                w,
            } => {
                self.rt_call(
                    rt::rt_get_ix as *const (),
                    &[
                        Arg::Imm(u64::from(base)),
                        Arg::Imm(u64::from(stride)),
                        Arg::Val(ix),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(d),
                    ],
                );
            }
            Inst::SetIx {
                base,
                stride,
                ix,
                v,
                w,
            } => {
                self.rt_call(
                    rt::rt_set_ix as *const (),
                    &[
                        Arg::Imm(u64::from(base)),
                        Arg::Imm(u64::from(stride)),
                        Arg::Val(ix),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(v),
                    ],
                );
            }
            Inst::Un { d, op, a, w } => {
                if op == UnOp::Not && w != Wid::W128 {
                    self.e.vload(RAX, a, w);
                    self.e.not_r(RAX);
                    self.e.vstore(d, RAX, w);
                } else {
                    self.rt_call(
                        rt::rt_una as *const (),
                        &[
                            Arg::Imm(rt::un_code(op)),
                            Arg::Imm(u64::from(w.bits())),
                            Arg::Ptr(a),
                            Arg::Ptr(d),
                        ],
                    );
                }
            }
            Inst::Bin { d, op, a, b, w } => self.gen_bin(d, op, a, b, w),
            Inst::FlagsX86 {
                d,
                kind,
                x,
                y,
                v,
                w,
            } => self.gen_flags_x86(d, kind, x, y, v, w),
            Inst::Tri { d, a, b, c, w, .. } => {
                self.rt_call(
                    rt::rt_tri as *const (),
                    &[
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                        Arg::Ptr(c),
                        Arg::Ptr(d),
                    ],
                );
            }
            Inst::Adc {
                d,
                dc,
                dv,
                a,
                b,
                c,
                w,
            } => {
                self.rt_call(
                    rt::rt_adc as *const (),
                    &[
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                        Arg::Val8(c),
                        Arg::Scratch,
                    ],
                );
                self.e.mov_rm(RAX, RSP, SCRATCH);
                self.e.vstore(d, RAX, w);
                self.e.mov_rm(RAX, RSP, SCRATCH + 16);
                self.e.vstore(dc, RAX, Wid::W1);
                self.e.mov_rm(RAX, RSP, SCRATCH + 32);
                self.e.vstore(dv, RAX, Wid::W1);
            }
            Inst::Cmp { d, op, a, b, w } => self.gen_cmp(d, op, a, b, w),
            Inst::FpCmp { d, op, a, b, w } => {
                self.rt_call(
                    rt::rt_fcmp as *const (),
                    &[
                        Arg::Imm(rt::fcmp_code(op)),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Ptr(a),
                        Arg::Ptr(b),
                    ],
                );
                self.e.vstore(d, RAX, Wid::W1);
            }
            Inst::Sel { d, c, t, f, w } => {
                if w == Wid::W128 {
                    self.e.mov_rm(RAX, RSP, slot(f));
                    self.e.mov_rm(RCX, RSP, slot(t));
                    self.e.test_cond(c);
                    self.e.cmovcc(0x5, RAX, RCX);
                    self.e.mov_mr(RSP, slot(d), RAX);
                    self.e.mov_rm(RAX, RSP, slot(f) + 8);
                    self.e.mov_rm(RCX, RSP, slot(t) + 8);
                    self.e.test_cond(c);
                    self.e.cmovcc(0x5, RAX, RCX);
                    self.e.mov_mr(RSP, slot(d) + 8, RAX);
                } else if std::env::var_os("POLYISA_JIT_NOSEL").is_some() {
                    // 診断: cmov を使わず分岐で選ぶ。
                    self.e.test_cond(c);
                    let els = self.e.jcc(0x4); // jz -> f
                    self.e.vload(RAX, t, w);
                    let done = self.e.jmp();
                    self.e.patch(els);
                    self.e.vload(RAX, f, w);
                    self.e.patch(done);
                    self.e.vstore(d, RAX, w);
                } else if matches!(w, Wid::W32 | Wid::W64) {
                    // aware: 被演算子を任意レジスタで受け、コピーなしで
                    // cmov。極性の規律: cmov は条件不成立で書かないので
                    // dest の初期値が結果になる。dest=f なら cmovne、
                    // dest=t なら cmove でなければならない。
                    let wide = w == Wid::W64;
                    // c がキャッシュにいるなら eviction 対象から外し、
                    // test をレジスタで行えるようにする。
                    let cexcl: Vec<u8> = self
                        .vreg
                        .get(c as usize)
                        .copied()
                        .flatten()
                        .into_iter()
                        .collect();
                    let rf = self.cload_excl(RAX, f, w, &[]);
                    let mut excl = vec![rf];
                    excl.extend_from_slice(&cexcl);
                    let rt = self.cload_excl(RCX, t, w, &excl);
                    self.gtest_cond(c);
                    let dead_f = false;
                    let dead_t = false;
                    let rd = if dead_f {
                        self.e.cmovcc_w(wide, 0x5, rf, rt); // cmovne: c!=0 なら t
                        rf
                    } else if dead_t {
                        self.e.cmovcc_w(wide, 0x4, rt, rf); // cmove: c==0 なら f
                        rt
                    } else {
                        let rd = [RAX, RCX, RDX]
                            .into_iter()
                            .find(|r| Some(*r) != Some(rf) && Some(*r) != Some(rt))
                            .unwrap_or(RDX);
                        self.e.mov_rr(rd, rf);
                        self.e.cmovcc_w(wide, 0x5, rd, rt);
                        rd
                    };
                    self.vclobber(rd);
                    self.cstore(d, rd, w);
                } else {
                    let rf = self.cload(RAX, f, w);
                    if rf != RAX {
                        self.e.mov_rr(RAX, rf);
                        self.vclobber(RAX);
                    }
                    let rt = self.cload(RCX, t, w);
                    if rt != RCX {
                        self.e.mov_rr(RCX, rt);
                        self.vclobber(RCX);
                    }
                    self.e.test_cond(c);
                    self.e.cmovcc(0x5, RAX, RCX);
                    self.vclobber(RAX);
                    self.cstore(d, RAX, w);
                }
            }
            Inst::Ext { d, op, a, from, to } => {
                if to == Wid::W128 {
                    // 下位はソースの幅で読んで置き、上位は Zext なら 0、
                    // Sext なら符号の複製で埋める。
                    match op {
                        Ext::Zext => {
                            self.e.vload(RAX, a, from);
                            self.e.store(RSP, slot(d), RAX, Wid::W64);
                            self.e.xor_rr(RAX, RAX);
                            self.e.store(RSP, slot(d) + 8, RAX, Wid::W64);
                        }
                        Ext::Sext => {
                            self.e.vsload(RAX, a, from);
                            self.e.store(RSP, slot(d), RAX, Wid::W64);
                            self.e.mov_rr(RCX, RAX);
                            self.e.sar_ri(RCX, 63);
                            self.e.store(RSP, slot(d) + 8, RCX, Wid::W64);
                        }
                        // Trunc で W128 行きはない（窄まない）が、
                        // 念のため下位を写して上位を 0 にする。
                        Ext::Trunc => {
                            self.e.vload(RAX, a, from);
                            self.e.store(RSP, slot(d), RAX, Wid::W64);
                            self.e.xor_rr(RAX, RAX);
                            self.e.store(RSP, slot(d) + 8, RAX, Wid::W64);
                        }
                    }
                } else {
                    // キャッシュにソースがあるとき、Zext はレジスタの値が
                    // そのまま結果になる（載っている値は正準形 — 幅で上位が
                    // 切られている）ので読み直しなしで写せる。Trunc はダメ:
                    // 元値の上位ビットが残ったままで、zext 等で幅をまたぐと
                    // ゴミが伝播する。
                    let ra = if matches!(op, Ext::Zext) {
                        self.cached(a)
                    } else {
                        None
                    };
                    if let Some(ra) = ra {
                        self.cstore(d, ra, to);
                    } else {
                        match op {
                            // 0 拡張は from 幅で読めば上位は 0。
                            Ext::Zext => self.e.vload(RAX, a, from),
                            Ext::Sext => {
                                self.e.vsload(RAX, a, from);
                                // 正準形（幅より上は 0）に直す。符号拡張は
                                // 上位全ビットに符号を複製するので、to 幅で
                                // 切れば値は正しい。これを怠ると 0xffffffffffffffff
                                // のような値がキャッシュに載り、Zext の
                                // キャッシュ再利用前提（載っている値は正準形）
                                // を壊す。
                                match to {
                                    Wid::W32 => self.e.mov_rr32(RAX, RAX),
                                    Wid::W16 => self.e.and_ri32(RAX, 0xffff),
                                    Wid::W8 | Wid::W1 => self.e.and_ri32(RAX, 0xff),
                                    _ => {}
                                }
                            }
                            // Trunc は min(from, to) 幅で読む。窄める向きでは
                            // 低位ビットがそのまま結果で上位は 0 の正準形。
                            // 拡げる向き（IR では zext 相当の意味）では
                            // スロットは from 幅ぶんしか有効でないため、
                            // from 幅で読まないと隣のゴミを拾う。
                            Ext::Trunc => self.e.vload(
                                RAX,
                                a,
                                if to.bits() < from.bits() { to } else { from },
                            ),
                        }
                        self.vclobber(RAX);
                        self.cstore(d, RAX, to);
                    }
                }
            }
            Inst::Cvt {
                d,
                op,
                a,
                from,
                to,
                rm,
            } => {
                let of = rt::cvt_code(op)
                    | u64::from(from.bits()) << 8
                    | u64::from(to.bits()) << 16
                    | u64::from(rm) << 24;
                self.rt_call(
                    rt::rt_cvt as *const (),
                    &[Arg::Imm(of), Arg::Ptr(a), Arg::Ptr(d)],
                );
            }
            Inst::Load {
                d,
                addr,
                w,
                acc,
                pc,
                next,
            } => {
                // 高速経路: shadow TLB を生成コードで直接引くのは、
                // リトルエンディアンで整列検査のないデータ読みのとき。
                // それ以外と TLB 不命中は従来どおりヘルパーへ。
                use polyisa_mem::{AccessKind, Align, Endian};
                let fast = mem_fast_enabled()
                    && acc.endian == Endian::Le
                    && acc.align != Align::Natural
                    && acc.kind == AccessKind::DataRead;
                if fast {
                    self.load_fast(d, addr, w, acc);
                } else {
                    self.rt_call_mem(
                        rt::rt_load as *const (),
                        &[
                            Arg::Val(addr),
                            Arg::Imm(u64::from(w.bits())),
                            Arg::Imm(rt::pack_access(acc)),
                            Arg::Ptr(d),
                        ],
                    );
                }
                self.fault_check(pc, next);
            }
            Inst::Store {
                addr,
                v,
                w,
                acc,
                pc,
                next,
            } => {
                // load と同じ条件で shadow TLB を直接引く。W128 は
                // 8 バイト 2 連装で書く（SSE の memset/memcpy 経路が
                // rt_store フォールバックの 99.5% を占める実測あり）。
                use polyisa_mem::{AccessKind, Align, Endian};
                let fast = mem_fast_enabled()
                    && acc.endian == Endian::Le
                    && acc.align != Align::Natural
                    && acc.kind == AccessKind::DataWrite;
                if fast {
                    self.store_fast(addr, v, w, acc);
                } else {
                    self.rt_call_mem(
                        rt::rt_store as *const (),
                        &[
                            Arg::Val(addr),
                            Arg::Imm(u64::from(w.bits())),
                            Arg::Imm(rt::pack_access(acc)),
                            Arg::Ptr(v),
                        ],
                    );
                }
                self.fault_check(pc, next);
            }
            Inst::Probe {
                addr,
                len,
                acc,
                pc,
                next,
            } => {
                self.rt_call_mem(
                    rt::rt_probe as *const (),
                    &[
                        Arg::Val(addr),
                        Arg::Imm(u64::from(len)),
                        Arg::Imm(rt::pack_access(acc)),
                    ],
                );
                self.fault_check(pc, next);
            }
            Inst::Cmpx {
                d,
                addr,
                old,
                new,
                w,
                acc,
                pc,
                next,
            } => {
                // io = {old, new, out} をスクラッチに組む。
                self.e.mov_rm(RAX, RSP, slot(old));
                self.e.mov_mr(RSP, SCRATCH, RAX);
                self.e.mov_rm(RAX, RSP, slot(old) + 8);
                self.e.mov_mr(RSP, SCRATCH + 8, RAX);
                self.e.mov_rm(RAX, RSP, slot(new));
                self.e.mov_mr(RSP, SCRATCH + 16, RAX);
                self.e.mov_rm(RAX, RSP, slot(new) + 8);
                self.e.mov_mr(RSP, SCRATCH + 24, RAX);
                self.rt_call_mem(
                    rt::rt_cmpx as *const (),
                    &[
                        Arg::Val(addr),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Imm(rt::pack_access(acc)),
                        Arg::Scratch,
                    ],
                );
                self.fault_check(pc, next);
                self.e.mov_rm(RAX, RSP, SCRATCH + 32);
                self.e.mov_mr(RSP, slot(d), RAX);
                self.e.mov_rm(RAX, RSP, SCRATCH + 40);
                self.e.mov_mr(RSP, slot(d) + 8, RAX);
            }
            Inst::LdRes {
                d,
                addr,
                w,
                acc,
                pc,
                next,
            } => {
                self.rt_call_mem(
                    rt::rt_ldres as *const (),
                    &[
                        Arg::Val(addr),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Imm(rt::pack_access(acc)),
                        Arg::Ptr(d),
                    ],
                );
                self.fault_check(pc, next);
            }
            Inst::StCond {
                d,
                addr,
                v,
                w,
                acc,
                pc,
                next,
            } => {
                self.rt_call_mem(
                    rt::rt_stcond as *const (),
                    &[
                        Arg::Val(addr),
                        Arg::Imm(u64::from(w.bits())),
                        Arg::Imm(rt::pack_access(acc)),
                        Arg::Ptr(v),
                        Arg::Scratch,
                    ],
                );
                self.fault_check(pc, next);
                self.e.mov_rm(RAX, RSP, SCRATCH);
                self.e.st8(RSP, slot(d), RAX);
            }
            Inst::If { c, ref t, ref f } => {
                // 末端 If の方向別サイト化: 両方向の pc が静的既知なら
                // 腕ごとにパッチサイトを立てる。サイトの形は共通
                // （chain_site のオフセットは不変）で、方向はどの
                // サイトが実行されたかで決まる。第2方向も遅延パッチで
                // 直跳び hit になり、ctrl スロットの往復も消える。
                if self.depth == 1
                    && self.tail2.is_some()
                    && self.pos as usize + 1 == self.rec.ir.ops.len()
                {
                    let (tpc, fpc) = self.tail2.take().expect("checked");
                    let els =
                        if let Some(fb) = self.fuse_br.get(self.pos as usize).copied().flatten() {
                            self.gen_flag_set(fb);
                            self.e.jcc(fb.cc ^ 1)
                        } else {
                            self.gtest_cond(c);
                            self.e.jcc(0x4) // jz -> else
                        };
                    let dirty0 = self.dirty;
                    self.gen_ops(strip_jump(t));
                    self.vflush();
                    self.emit_tail(CtrlSrc::Imm(tpc));
                    // t 腕内の早期出口(exit/unimpl/fault)はエピローグに
                    // write-back を委譲するので、t 側の汚れは最終の
                    // エピローグ集合へ合流させる必要がある。
                    let dirty_t = self.dirty;
                    let p = self.e.jmp();
                    self.epi.push(p);
                    // f 経路の write-back は If 以前・f 自身の汚れ
                    // だけでよい（t の汚れは t 側のサイト前に書いた）。
                    self.dirty = dirty0;
                    self.e.patch(els);
                    self.gen_ops(strip_jump(f));
                    self.vflush();
                    self.emit_tail(CtrlSrc::Imm(fpc));
                    // キャッシュレジスタは常に対応フィールドの現値を
                    // 持つので、エピローグの集合を保守的に広げても
                    // 書き戻す値は正しい。
                    for i in 0..4 {
                        self.dirty[i] |= dirty_t[i];
                    }
                    return;
                }
                if self.depth == 1
                    && let Some(fb) = self.fuse_br.get(self.pos as usize).copied().flatten()
                {
                    // 融合: ホスト算術で旗を立て直し jcc にする。
                    // 条件が偽(取らない)側へ飛ぶので cc を反転する。
                    self.gen_flag_set(fb);
                    let els = self.e.jcc(fb.cc ^ 1);
                    self.gen_ops(t);
                    self.vflush();
                    let end = self.e.jmp();
                    self.e.patch(els);
                    self.gen_ops(f);
                    self.vflush();
                    self.e.patch(end);
                    return;
                }
                self.gtest_cond(c);
                let els = self.e.jcc(0x4); // jz -> else
                self.gen_ops(t);
                // then 腕の中で立てたキャッシュは、実行時に then を
                // 通ったときだけロードが行われる。コンパイル時の状態を
                // そのまま else 腕・合流へ持ち越すと、通っていない経路で
                // 「レジスタにあるはず」の値が入っていない。腕の境界と
                // 合流で落とす（write-through なので落とすだけで正しい）。
                self.vflush();
                let end = self.e.jmp();
                self.e.patch(els);
                self.gen_ops(f);
                self.vflush();
                self.e.patch(end);
            }
            Inst::Jump { v } => {
                // スロット上位の stale ゴミを読まないよう幅で読む。
                let w = self.rec.ir.wids[v as usize];
                self.e.load(RAX, RSP, slot(v), w, false);
                self.e.mov_mr(RSP, 0, RAX);
            }
            Inst::Branch { c, target } => {
                if self.depth == 1
                    && let Some(fb) = self.fuse_br.get(self.pos as usize).copied().flatten()
                {
                    self.gen_flag_set(fb);
                    let skip = self.e.jcc(fb.cc ^ 1);
                    self.e.mov_ri(RAX, target);
                    self.e.mov_mr(RSP, 0, RAX);
                    self.e.patch(skip);
                    return;
                }
                self.gtest_cond(c);
                let skip = self.e.jcc(0x4);
                self.e.mov_ri(RAX, target);
                self.e.mov_mr(RSP, 0, RAX);
                self.e.patch(skip);
            }
            Inst::Exit { e, pc, next } => self.exit_stub(e, pc, next),
            Inst::Unimpl { pc } => self.unimpl_stub(pc),
            Inst::Hint { .. } => {}
        }
    }

    /// `Bin` のコード生成。
    /// キャッシュを全部落とす。rt_call・未変換の op・分岐など
    /// レジスタを黙って壊すものの前で呼ぶ。write-through なので
    /// 落とすだけで正しさは保たれる。
    pub(super) fn vflush(&mut self) {
        if self.naive {
            for v in self.vreg.iter_mut() {
                *v = None;
            }
            self.rhead = [u32::MAX; 16];
            return;
        }
        for r in 0..16u8 {
            self.vclobber(r);
        }
    }
    /// レジスタ `r` の追跡だけを消す（r が壊れたとき）。
    /// 値は複数のエイリアスを持ち得る（Ext の no-op 化など）ので
    /// 1 本とは限らない `rhead` のチェインを辿って消す。
    /// `naive` では `vreg` の全走査で消す（照合用）。
    pub(super) fn vclobber(&mut self, r: u8) {
        if self.naive {
            for v in self.vreg.iter_mut() {
                if *v == Some(r) {
                    *v = None;
                }
            }
            self.rhead[r as usize] = u32::MAX;
            return;
        }
        let mut v = self.rhead[r as usize];
        while v != u32::MAX {
            self.vreg[v as usize] = None;
            v = self.vnext[v as usize];
        }
        self.rhead[r as usize] = u32::MAX;
    }
    /// `vreg[id] = Some(r)` の連結リスト側への反映。値→レジスタ
    /// の代入は常にキャッシュにいない値にだけ起きる（def は新規、
    /// cload はミス時のみ）ので push で整合する。
    pub(super) fn track(&mut self, id: Id, r: u8) {
        self.vnext[id as usize] = self.rhead[r as usize];
        self.rhead[r as usize] = id;
    }
    /// `id` の値を優先レジスタで返す。キャッシュにあれば
    /// そのレジスタを返し、なければ prefer に読んで記憶する。
    /// 呼び出し側は返ったレジスタをそのまま被演算子に使える。
    pub(super) fn cload(&mut self, prefer: u8, id: Id, w: Wid) -> u8 {
        self.cload_excl(prefer, id, w, &[])
    }
    /// `excl` のレジスタは in-flight の被演算子が入っている
    /// 可能性があるので eviction 対象から外す。
    pub(super) fn cload_excl(&mut self, prefer: u8, id: Id, w: Wid, excl: &[u8]) -> u8 {
        if let Some(r) = self.vreg.get(id as usize).copied().flatten() {
            return r;
        }
        // 複数回使われる値は永続レジスタ（rsi/rdi/r8/r9）に載せる。
        // 非算術 op が rax/rcx/rdx を壊しても生き残る。
        const PERSIST: [u8; 4] = [RSI, RDI, R8, R9];
        let multi = self.uses.get(id as usize).copied().unwrap_or(0) >= 2;
        // prefer が excl に入っている（in-flight の被演算子がいる）
        // なら別のスクラッチを選ぶ。選ばないとロードで被演算子を
        // 上書きする。
        let prefer = if excl.contains(&prefer) {
            [RAX, RCX, RDX]
                .into_iter()
                .find(|r| !excl.contains(r))
                .unwrap_or(prefer)
        } else {
            prefer
        };
        let r = if multi {
            let mut picked = None;
            for k in 0..PERSIST.len() {
                let cand = PERSIST[(self.prot + k) % PERSIST.len()];
                if !excl.contains(&cand) {
                    picked = Some(cand);
                    self.prot += k + 1;
                    break;
                }
            }
            picked.unwrap_or(prefer)
        } else {
            prefer
        };
        self.vclobber(r);
        self.e.load(r, RSP, slot(id), w, false);
        if (id as usize) < self.slotread.len() {
            self.slotread[id as usize] = true;
        }
        self.vreg[id as usize] = Some(r);
        self.track(id, r);
        r
    }
    /// 破壊的 reuse が許されるレジスタか。r12-r15 はフィールド
    /// キャッシュで、Get のエイリアスで値が載りうるが、書き込むと
    /// フィールドそのものが壊れるので対象外。
    pub(super) fn scratch_reg(r: u8) -> bool {
        !matches!(r, R12 | R13 | R14 | R15)
    }

    /// 条件値のテスト。キャッシュにあればレジスタのバイト test、
    /// なければスロットを読むが slotread を立てる（deadstore の
    /// 不変条件: スロットを読む経路はすべて記録する）。
    pub(super) fn gtest_cond(&mut self, c: Id) {
        if let Some(r) = self.vreg.get(c as usize).copied().flatten() {
            self.e.test8_rr(r);
        } else {
            self.e.cmp8_m(RSP, slot(c));
            if (c as usize) < self.slotread.len() {
                self.slotread[c as usize] = true;
            }
        }
    }
    /// write-through の書き出し。スロットに書いたうえで、
    /// レジスタが値を保持していることを記憶する。
    pub(super) fn cstore(&mut self, id: Id, r: u8, w: Wid) {
        let dead = self
            .deadstore
            .as_ref()
            .is_some_and(|ds| ds.get(id as usize).copied().unwrap_or(false));
        if !dead {
            self.e.store(RSP, slot(id), r, w);
        }
        // 同じ値を保持していた他レジスタの記憶を消す
        // （重複はないはずだが幅違いの読みに備えて単独にする）。
        self.vreg[id as usize] = Some(r);
        self.track(id, r);
    }
    /// `id` がキャッシュにあるときのレジスタ。
    pub(super) fn cached(&self, id: Id) -> Option<u8> {
        self.vreg.get(id as usize).copied().flatten()
    }
}
