// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! IR の使用回数・エスケープ・固定レジスタ選択・デッドストア解析である。

use polyisa_ir::{BinOp, Ext, Id, Inst, Recorded, UnOp, Wid};

use super::codegen::Gen;
use super::{R8, R9, R12, R13, R14, R15, RAX, RCX, RDI, RDX, RSI, VALS};

/// 値の使用回数を数える（remap_ref の写し — opt.rs は private）。
pub(super) fn count_uses(i: &Inst, uses: &mut Vec<u32>) {
    let mut bump = |id: Id| {
        if (id as usize) < uses.len() {
            uses[id as usize] += 1;
        }
    };
    match i {
        Inst::Const { .. } | Inst::Get { .. } | Inst::Exit { .. } | Inst::Unimpl { .. } => {}
        Inst::Set { v, .. } => bump(*v),
        Inst::GetIx { ix, .. } => bump(*ix),
        Inst::SetIx { ix, v, .. } => {
            bump(*ix);
            bump(*v);
        }
        Inst::Un { a, .. } => bump(*a),
        Inst::Bin { a, b, .. } | Inst::Cmp { a, b, .. } | Inst::FpCmp { a, b, .. } => {
            bump(*a);
            bump(*b);
        }
        Inst::Tri { a, b, c, .. } | Inst::Adc { a, b, c, .. } => {
            bump(*a);
            bump(*b);
            bump(*c);
        }
        Inst::Sel { c, t, f, .. } => {
            bump(*c);
            bump(*t);
            bump(*f);
        }
        Inst::FlagsX86 { x, y, v, .. } => {
            bump(*x);
            bump(*y);
            bump(*v);
        }
        Inst::Ext { a, .. } | Inst::Cvt { a, .. } => bump(*a),
        Inst::Load { addr, .. } | Inst::Probe { addr, .. } | Inst::LdRes { addr, .. } => {
            bump(*addr)
        }
        Inst::Store { addr, v, .. } | Inst::StCond { addr, v, .. } => {
            bump(*addr);
            bump(*v);
        }
        Inst::Cmpx { addr, old, new, .. } => {
            bump(*addr);
            bump(*old);
            bump(*new);
        }
        Inst::If { c, t, f } => {
            bump(*c);
            for x in t.iter().chain(f.iter()) {
                count_uses(x, uses);
            }
        }
        Inst::Jump { v } | Inst::Branch { c: v, .. } => bump(*v),
        Inst::Hint { v, .. } => bump(*v),
    }
}

/// op の使う値を全部集める（If のネスト内も潰して含める）。
pub(super) fn collect_uses(i: &Inst, out: &mut Vec<Id>) {
    match i {
        Inst::Const { .. } | Inst::Get { .. } | Inst::Exit { .. } | Inst::Unimpl { .. } => {}
        Inst::Set { v, .. } => out.push(*v),
        Inst::GetIx { ix, .. } => out.push(*ix),
        Inst::SetIx { ix, v, .. } => {
            out.push(*ix);
            out.push(*v);
        }
        Inst::Un { a, .. } => out.push(*a),
        Inst::Bin { a, b, .. } | Inst::Cmp { a, b, .. } | Inst::FpCmp { a, b, .. } => {
            out.push(*a);
            out.push(*b);
        }
        Inst::Tri { a, b, c, .. } | Inst::Adc { a, b, c, .. } => {
            out.push(*a);
            out.push(*b);
            out.push(*c);
        }
        Inst::Sel { c, t, f, .. } => {
            out.push(*c);
            out.push(*t);
            out.push(*f);
        }
        Inst::FlagsX86 { x, y, v, .. } => {
            out.push(*x);
            out.push(*y);
            out.push(*v);
        }
        Inst::Ext { a, .. } | Inst::Cvt { a, .. } => out.push(*a),
        Inst::Load { addr, .. } | Inst::Probe { addr, .. } | Inst::LdRes { addr, .. } => {
            out.push(*addr)
        }
        Inst::Store { addr, v, .. } | Inst::StCond { addr, v, .. } => {
            out.push(*addr);
            out.push(*v);
        }
        Inst::Cmpx { addr, old, new, .. } => {
            out.push(*addr);
            out.push(*old);
            out.push(*new);
        }
        Inst::If { c, t, f } => {
            out.push(*c);
            for x in t.iter().chain(f.iter()) {
                collect_uses(x, out);
            }
        }
        Inst::Jump { v } | Inst::Branch { c: v, .. } => out.push(*v),
        Inst::Hint { v, .. } => out.push(*v),
    }
}

/// 値ごとの最終使用位置（トップレベルの op 番号）。If 内での使用は
/// その If の位置に潰す（保守的 — 延びるぶんには壊さないだけ）。
pub(super) fn compute_lastuse(ir: &polyisa_ir::Ir) -> Vec<u32> {
    let n = ir.wids.len();
    let mut last = vec![0u32; n];
    let mut tmp = Vec::new();
    for (pos, i) in ir.ops.iter().enumerate() {
        collect_uses(i, &mut tmp);
        for &u in &tmp {
            if (u as usize) < n {
                last[u as usize] = pos as u32;
            }
        }
        tmp.clear();
    }
    last
}

/// 静的エスケープ解析。aware な Bin（Add/Sub/And/Or/Xor の W32/W64）
/// の被演算子としてだけ使われる値はスロットを介さずに済む可能性が
/// ある。それ以外の使用（Cmp/Sel/シフト/rt_call/Set/test_cond 等）は
/// すべてスロットを通信路にするので escape とみなす。
pub(super) fn scan_escape(ir: &polyisa_ir::Ir) -> Vec<bool> {
    let mut esc = vec![false; ir.wids.len()];
    let mut tmp = Vec::new();
    fn aware(i: &Inst) -> bool {
        match i {
            Inst::Bin {
                op: BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor,
                w: Wid::W32 | Wid::W64,
                ..
            } => true,
            // Cmp/Sel は aware emission がレジスタから読み、
            // スロットを読む fallback でも slotread を立てる。
            Inst::Cmp {
                w: Wid::W32 | Wid::W64,
                ..
            }
            | Inst::Sel {
                w: Wid::W32 | Wid::W64,
                ..
            } => true,
            // 非 W128 の Set も cload 経由。W128 はスロット直読み。
            Inst::Set { w, .. } => *w != Wid::W128,
            _ => false,
        }
    }
    fn walk(i: &Inst, esc: &mut [bool], tmp: &mut Vec<Id>) {
        if aware(i) {
            return;
        }
        if let Inst::If { c: _, t, f } = i {
            // 条件は gtest_cond が読む。キャッシュミスでは slotread が
            // 立つので escape しなくてよい。
            for x in t.iter().chain(f.iter()) {
                walk(x, esc, tmp);
            }
            return;
        }
        collect_uses(i, tmp);
        for &u in tmp.iter() {
            if (u as usize) < esc.len() {
                esc[u as usize] = true;
            }
        }
        tmp.clear();
    }
    for i in ir.ops.iter() {
        walk(i, &mut esc, &mut tmp);
    }
    esc
}

/// この op の emission が rt_call（ヘルパー）を通るか。
/// 通るものは全スクラッチレジスタを壊す。inline になるのは
/// W128 でない整数の算術・シフト・乗算と Not だけ。
pub(super) fn op_has_rt_call(i: &Inst) -> bool {
    match i {
        Inst::Cmp { w, .. } | Inst::Sel { w, .. } => *w == Wid::W128,
        Inst::Ext { to, .. } => *to == Wid::W128,
        Inst::Un { op, w, .. } => *op != UnOp::Not || *w == Wid::W128,
        Inst::Bin { op, w, .. } => {
            *w == Wid::W128
                || !matches!(
                    op,
                    BinOp::Add
                        | BinOp::Sub
                        | BinOp::And
                        | BinOp::Or
                        | BinOp::Xor
                        | BinOp::Mul
                        | BinOp::Shl
                        | BinOp::ShrL
                        | BinOp::ShrA
                )
        }
        Inst::Const { .. }
        | Inst::Get { .. }
        | Inst::Set { .. }
        | Inst::FlagsX86 { .. }
        | Inst::Jump { .. }
        | Inst::Branch { .. }
        | Inst::Exit { .. }
        | Inst::Unimpl { .. }
        | Inst::Hint { .. } => false,
        // If は本体の emission に再帰し、中で何でも起こり得る。
        Inst::If { .. } => true,
        _ => true,
    }
}

/// 値スロットの番地。
pub(super) fn slot(id: Id) -> i32 {
    VALS + id as i32 * 16
}

/// 前計算表。deadstore 解析（`Sim`）と `Gen` で共有する。
pub(super) struct ScanTabs {
    /// 固定レジスタに載せるフィールド（`pick_cache`）。
    pub(super) cache: Vec<((u32, Wid), u8)>,
    /// 定数値の写像。
    pub(super) kmap: Vec<Option<u128>>,
    /// 値ごとの使用回数。
    pub(super) uses: Vec<u32>,
    /// 値ごとの最終使用位置。
    pub(super) lastuse: Vec<u32>,
}

pub(super) fn scan_tables(ir: &polyisa_ir::Ir) -> ScanTabs {
    let mut kmap = vec![None; ir.wids.len()];
    for i in &ir.ops {
        if let Inst::Const { d, v, .. } = *i {
            kmap[d as usize] = Some(v);
        }
    }
    let mut uses = vec![0u32; ir.wids.len()];
    for i in &ir.ops {
        count_uses(i, &mut uses);
    }
    ScanTabs {
        cache: pick_cache(ir),
        kmap,
        uses,
        lastuse: compute_lastuse(ir),
    }
}

/// POLYISA_JIT_DSCHECK: deadstore 解析の結果を旧来の捨て emission
/// シミュレーションと照合する診断。ずれたら panic（意味論一致の
/// 検査は正しさの要点なので黙って進めない）。
pub(super) fn dscheck_enabled() -> bool {
    static ONCE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ONCE.get_or_init(|| std::env::var_os("POLYISA_JIT_DSCHECK").is_some())
}

/// deadstore 解析: `Gen` が emission 中に回している値レジスタ
/// キャッシュ（`vreg`）の状態遷移だけを再生し、スロットを読む値を
/// `slotread` に記録する。バイトは出さない。
/// `gen_ops`/`gen_inst`/`gen_bin`/`gen_cmp`/`Sel` の分岐構造と
/// 状態効果を 1 対 1 で対応させることが正しさの要点。対応関係は
/// `dead_scan_matches_emission`（テスト）と POLYISA_JIT_DSCHECK
/// （実 IR での実行時照合）が検査する。
/// `Gen` の `vclobber`/`vflush` は値に別レジスタの別名が載りうる
/// （Ext の再利用など）ために `vreg` 全走査で消しており、それが
/// パス 1 のコストの本体だった。ここではレジスタ→値の連結リスト
/// （`rhead`/`vnext`）を別途持って clobber を常駐値分だけにする。
/// 値→レジスタの代入は常に空の値にだけ起きる（def は新規・cload
/// はミス時のみ）ので、代入点で push・消去点でリストを辿って
/// 消せば `vreg` と整合する。`Gen` 側の `rval` は emission で
/// 読まれないので持たない。
struct Sim<'a> {
    t: &'a ScanTabs,
    /// 値レジスタキャッシュ（`Gen::vreg` に対応）。
    vreg: Vec<Option<u8>>,
    /// レジスタ→そのレジスタを保持する値の連結リスト頭。
    rhead: [u32; 16],
    /// 値→同じレジスタを保持する次の値（rhead のチェイン）。
    vnext: Vec<u32>,
    /// スロットが読まれた値（`Gen::slotread` に対応）。
    slotread: Vec<bool>,
    /// 永続レジスタの round-robin 指針。
    prot: usize,
    /// いま処理している op の位置（トップレベル番号）。
    pos: u32,
    /// If 本体のネスト深さ。
    depth: u32,
    /// 破壊的 emission の可否（POLYISA_JIT_NODESTRUCT で off）。
    destruct: bool,
    /// 破壊的 emission の位置上限（POLYISA_JIT_DESTRUCT_MAXPOS）。
    maxpos: u32,
    /// POLYISA_JIT_GETALIAS。
    getalias: bool,
    /// POLYISA_JIT_NOSEL。
    nosel: bool,
}

impl<'a> Sim<'a> {
    fn new(ir: &polyisa_ir::Ir, t: &'a ScanTabs) -> Self {
        Sim {
            t,
            vreg: vec![None; ir.wids.len()],
            rhead: [u32::MAX; 16],
            vnext: vec![u32::MAX; ir.wids.len()],
            slotread: vec![false; ir.wids.len()],
            prot: 0,
            pos: 0,
            depth: 0,
            destruct: std::env::var_os("POLYISA_JIT_NODESTRUCT").is_none(),
            maxpos: std::env::var("POLYISA_JIT_DESTRUCT_MAXPOS")
                .ok()
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(u32::MAX),
            getalias: std::env::var_os("POLYISA_JIT_GETALIAS").is_some(),
            nosel: std::env::var_os("POLYISA_JIT_NOSEL").is_some(),
        }
    }

    /// `id` のスロット読み出しを記録する。
    fn mark_read(&mut self, id: Id) {
        if (id as usize) < self.slotread.len() {
            self.slotread[id as usize] = true;
        }
    }

    /// `Gen::vflush` に対応。rt_call・未変換の op などレジスタを
    /// 黙って壊すものの前のキャッシュ破棄。フィールドレジスタへの
    /// エイリアスも落ちるので 16 本すべてを辿る。
    fn vflush(&mut self) {
        for r in 0..16u8 {
            self.vclobber(r);
        }
    }
    /// `Gen::vclobber` に対応。r が壊れたときの追跡消去。
    /// `rhead` のチェインを辿るので保持値の数だけで済む。
    fn vclobber(&mut self, r: u8) {
        let mut v = self.rhead[r as usize];
        while v != u32::MAX {
            self.vreg[v as usize] = None;
            v = self.vnext[v as usize];
        }
        self.rhead[r as usize] = u32::MAX;
    }
    /// `vreg[id] = Some(r)` の rmap 側への反映。
    fn track(&mut self, id: Id, r: u8) {
        self.vnext[id as usize] = self.rhead[r as usize];
        self.rhead[r as usize] = id;
    }
    /// `Gen::cload` に対応。
    fn cload(&mut self, prefer: u8, id: Id) -> u8 {
        self.cload_excl(prefer, id, &[])
    }
    /// `Gen::cload_excl` に対応。キャッシュ命中ならそのレジスタ、
    /// ミスなら選んだレジスタに読むとして `slotread` を立てる。
    fn cload_excl(&mut self, prefer: u8, id: Id, excl: &[u8]) -> u8 {
        if let Some(r) = self.vreg.get(id as usize).copied().flatten() {
            return r;
        }
        const PERSIST: [u8; 4] = [RSI, RDI, R8, R9];
        let multi = self.t.uses.get(id as usize).copied().unwrap_or(0) >= 2;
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
        self.mark_read(id);
        self.vreg[id as usize] = Some(r);
        self.track(id, r);
        r
    }
    /// `Gen::gtest_cond` に対応。キャッシュミスならスロットを読む。
    fn gtest_cond(&mut self, c: Id) {
        if self.vreg.get(c as usize).copied().flatten().is_none() {
            self.mark_read(c);
        }
    }
    /// `Gen::cstore` に対応。スロットへの書き出しは計画対象だが
    /// キャッシュ登録は常に起きる。Gen と同じく保持中のレジスタは
    /// 消さない（Ext 系のエイリアス経路では既保持が残る）。
    fn cstore(&mut self, id: Id, r: u8) {
        self.vreg[id as usize] = Some(r);
        self.track(id, r);
    }
    /// `Gen::cached` に対応。
    fn cached(&self, id: Id) -> Option<u8> {
        self.vreg.get(id as usize).copied().flatten()
    }
    /// `Gen::scratch_reg` に対応。
    fn scratch_reg(r: u8) -> bool {
        !matches!(r, R12 | R13 | R14 | R15)
    }

    /// `Gen::gen_ops` に対応。
    fn scan_ops(&mut self, ops: &[Inst]) {
        self.depth += 1;
        for (pos, i) in ops.iter().enumerate() {
            self.pos = pos as u32;
            // キャッシュ対応でない op はレジスタを黙って使うので
            // 先に落とす（write-through なので落とすだけで正しい）。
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
                    // Get/Set は aware: 壊す経路は個別に処理する。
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
            self.scan_inst(i);
        }
        self.depth -= 1;
    }

    /// `Gen::gen_inst` のキャッシュ状態効果だけを再現する。
    /// スロットを読む非 aware 経路（rt_call 引数・vload 等）は
    /// `scan_escape` が escape として拾うので、ここでは
    /// aware 経路の読み出しとキャッシュ遷移だけを扱う。
    fn scan_inst(&mut self, i: &Inst) {
        match *i {
            Inst::Get { d, off, w } => {
                if w == Wid::W128 {
                    self.vclobber(RAX);
                } else if self.getalias
                    && let Some(&(_, fr)) = self.t.cache.iter().find(|(f, _)| *f == (off, w))
                {
                    // フィールドレジスタへのエイリアス（POLYISA_JIT_GETALIAS）。
                    self.vreg[d as usize] = Some(fr);
                    self.track(d, fr);
                } else {
                    self.vclobber(RAX);
                }
            }
            Inst::Set { off, w, v } => {
                if w == Wid::W128 {
                    self.vclobber(RAX);
                } else {
                    self.cload(RAX, v);
                    // キャッシュ対象フィールドのレジスタはエイリアスして
                    // いる値を落とす（set_field の vclobber）。
                    if let Some(&(_, r)) = self.t.cache.iter().find(|(f, _)| *f == (off, w)) {
                        self.vclobber(r);
                    }
                }
            }
            Inst::Bin { d, op, a, b, w } => self.scan_bin(d, op, a, b, w),
            Inst::Cmp { d, a, b, w, .. } => self.scan_cmp(d, a, b, w),
            Inst::Sel { d, c, t, f, w } => self.scan_sel(d, c, t, f, w),
            Inst::Ext { d, op, a, to, .. } => {
                if to != Wid::W128 {
                    // Zext はキャッシュの正準形をそのまま再利用できる。
                    let ra = matches!(op, Ext::Zext).then(|| self.cached(a)).flatten();
                    if let Some(ra) = ra {
                        self.cstore(d, ra);
                    } else {
                        self.vclobber(RAX);
                        self.cstore(d, RAX);
                    }
                }
            }
            Inst::If { c, ref t, ref f } => {
                // 前処理の vflush のあと条件を読むので常にミスになる。
                self.gtest_cond(c);
                self.scan_ops(t);
                // 腕の境界と合流で落とす（Gen と同じく）。
                self.vflush();
                self.scan_ops(f);
                self.vflush();
            }
            Inst::Branch { c, .. } => self.gtest_cond(c),
            _ => {}
        }
    }

    /// `Gen::gen_cmp` に対応。
    fn scan_cmp(&mut self, d: Id, a: Id, b: Id, w: Wid) {
        if w == Wid::W128 {
            return; // ヘルパー呼び出し（前処理で flush 済み）。
        }
        if !matches!(w, Wid::W32 | Wid::W64) {
            // スロット経由。結果を置く rax の追跡だけ消す。
            self.vclobber(RAX);
            return;
        }
        let wide = w == Wid::W64;
        let ra = self.cload_excl(RAX, a, &[]);
        // 定数被演算子の即値折り込み（Gen と同じ条件）。
        let kb = self.t.kmap.get(b as usize).copied().flatten();
        let imm = kb.and_then(|v| {
            if wide {
                let v32 = v as u64 as i64 as i32;
                (i64::from(v32) == v as u64 as i64).then_some(v32)
            } else {
                Some(v as u32 as i32)
            }
        });
        let rb = if imm.is_none() {
            Some(self.cload_excl(RCX, b, &[ra]))
        } else {
            None
        };
        // 結果の置き場: dead_a/dead_b の破壊的 reuse は現状無効なので
        // 被演算子と被らないスクラッチ（Gen と同じ選択）。
        let rd = [RAX, RCX, RDX]
            .into_iter()
            .find(|r| Some(*r) != Some(ra) && Some(*r) != rb)
            .unwrap_or(RDX);
        self.vclobber(rd);
        self.cstore(d, rd);
    }

    /// `Gen::gen_inst` の `Sel` 腕に対応。
    fn scan_sel(&mut self, d: Id, c: Id, t: Id, f: Id, w: Wid) {
        if w == Wid::W128 || self.nosel {
            // W128 はスロット直読み、NOSEL は分岐形。どちらも
            // キャッシュ状態効果はない（スロット読みは escape 側）。
            return;
        }
        if matches!(w, Wid::W32 | Wid::W64) {
            // aware: c がキャッシュにいるなら eviction 対象から外す
            // （Gen が cexcl に入れるのと同じ順序で読む）。
            let cr = self.cached(c);
            let rf = self.cload_excl(RAX, f, &[]);
            let mut excl = [rf, 0];
            let mut exn = 1;
            if let Some(cr) = cr {
                excl[1] = cr;
                exn = 2;
            }
            let rt = self.cload_excl(RCX, t, &excl[..exn]);
            self.gtest_cond(c);
            // dead_f/dead_t は現状無効 — 被演算子と被らないスクラッチ。
            let rd = [RAX, RCX, RDX]
                .into_iter()
                .find(|r| *r != rf && *r != rt)
                .unwrap_or(RDX);
            self.vclobber(rd);
            self.cstore(d, rd);
        } else {
            let rf = self.cload(RAX, f);
            if rf != RAX {
                self.vclobber(RAX);
            }
            let rt = self.cload(RCX, t);
            if rt != RCX {
                self.vclobber(RCX);
            }
            self.vclobber(RAX);
            self.cstore(d, RAX);
        }
    }

    /// `Gen::gen_bin` に対応。
    fn scan_bin(&mut self, d: Id, op: BinOp, a: Id, b: Id, w: Wid) {
        let arith = matches!(
            op,
            BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor
        );
        // キャッシュ対応でないパス（W128・シフト・ヘルパー）は
        // レジスタを黙って使うので先に落とす。
        if !(arith && w != Wid::W128) {
            self.vflush();
        }
        if !(arith && matches!(w, Wid::W32 | Wid::W64)) {
            return;
        }
        // aware: 定数被演算子は即値に折り込み、可換なら後ろに回す。
        let commutative = !matches!(op, BinOp::Sub);
        let (a, b) = if commutative
            && self.t.kmap.get(a as usize).copied().flatten().is_some()
            && self.t.kmap.get(b as usize).copied().flatten().is_none()
        {
            (b, a)
        } else {
            (a, b)
        };
        let kb = self.t.kmap.get(b as usize).copied().flatten();
        let imm = kb.and_then(|v| {
            let v32 = v as u64 as i64 as i32;
            (i64::from(v32) == v as u64 as i64).then_some(v32)
        });
        let ra = self.cload_excl(RAX, a, &[]);
        let dead_a = self.destruct
            && self.depth == 1
            && a != b
            && self.pos < self.maxpos
            && Self::scratch_reg(ra)
            && self.t.lastuse.get(a as usize).copied().unwrap_or(0) == self.pos;
        let dst = if dead_a { ra } else { RAX };
        if imm.is_none() && self.cached(b).is_none_or(|rb| rb == dst) {
            // メモリ被演算子としてスロットを読む。
            self.mark_read(b);
        }
        self.vclobber(dst);
        self.cstore(d, dst);
    }
}

/// deadstore 計画を emission なしの状態遷移走査で計算する。
/// 戻り値の `ds[i]` は「値 `i` のスロットが一度も読まれない」
/// （escape もスロット読み出しもない）こと。
pub(super) fn dead_scan(ir: &polyisa_ir::Ir, t: &ScanTabs) -> Vec<bool> {
    let mut s = Sim::new(ir, t);
    s.scan_ops(&ir.ops);
    let esc = scan_escape(ir);
    s.slotread
        .iter()
        .zip(esc.iter())
        .map(|(&r, &e)| !r && !e)
        .collect()
}

/// 旧来のパス 1: 捨て emission でキャッシュシミュレーションを回し、
/// スロットが読まれた値を洗い出す。`dead_scan` の照合用（診断と
/// テストで使う。ストアの有無はキャッシュの状態遷移に影響しない
/// ので、パス 2 と同じシミュレーションになる）。
pub(super) fn deadstore_by_emission(rec: &Recorded) -> Vec<bool> {
    let mut g = Gen::new(rec, scan_tables(&rec.ir), true);
    // オラクルは `Sim` とは別実装（vreg 全走査）で意味論を再現する。
    g.naive = true;
    let _ = g.build();
    (0..rec.ir.wids.len())
        .map(|i| !g.escaped[i] && !g.slotread[i])
        .collect()
}

/// 固定レジスタに載せるフィールドを選ぶ。条件：
/// - 幅が 64 ビット以下
/// - 同じ範囲を別の幅で読み書きしない（重複を避ける）
/// - 動的添字アクセスがブロックにない（何にでも当たり得るため）
/// - アクセス数の多い順に 4 つまで
pub(super) fn pick_cache(ir: &polyisa_ir::Ir) -> Vec<((u32, Wid), u8)> {
    use std::collections::{HashMap, HashSet};
    let mut count: HashMap<(u32, Wid), u32> = HashMap::new();
    let mut has_ix = false;
    fn walk(ops: &[Inst], count: &mut HashMap<(u32, Wid), u32>, has_ix: &mut bool) {
        for i in ops {
            match *i {
                Inst::Get { off, w, .. } | Inst::Set { off, w, .. } => {
                    *count.entry((off, w)).or_insert(0) += 1;
                }
                Inst::GetIx { .. } | Inst::SetIx { .. } => *has_ix = true,
                Inst::If { ref t, ref f, .. } => {
                    walk(t, count, has_ix);
                    walk(f, count, has_ix);
                }
                _ => {}
            }
        }
    }
    walk(&ir.ops, &mut count, &mut has_ix);
    if has_ix || std::env::var_os("POLYISA_JIT_NOCACHE").is_some() {
        return Vec::new();
    }
    // 重なり合う範囲の読み書きが別幅であるフィールドは外す。
    let fields: Vec<(u32, Wid)> = count.keys().copied().collect();
    let mut bad = HashSet::new();
    for &(a, wa) in &fields {
        for &(b, wb) in &fields {
            if (a, wa) == (b, wb) {
                continue;
            }
            let (a0, a1) = (a as u64, a as u64 + u64::from(wa.bytes()));
            let (b0, b1) = (b as u64, b as u64 + u64::from(wb.bytes()));
            if a0 < b1 && b0 < a1 {
                bad.insert((a, wa));
            }
        }
    }
    const REGS: [u8; 4] = [R12, R13, R14, R15];
    let mut cand: Vec<((u32, Wid), u32)> = count
        .into_iter()
        .filter(|(f, _)| f.1 != Wid::W128 && !bad.contains(f))
        .collect();
    cand.sort_by_key(|(_, n)| core::cmp::Reverse(*n));
    cand.into_iter()
        .take(4)
        .zip(REGS)
        .map(|((f, _), r)| (f, r))
        .collect()
}
