// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86map モデルの実装側センサスと encodings.jsonl の decode 欄更新。

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use polyisa_isadl::model::{MapInsn, MapItem, PfxSel, VexL};
use polyisa_isadl::pred::PredCtx;
use polyisa_isadl::{Model, Pred};

use crate::json::{self, Json};
use crate::specs;

use super::ledger::{self, Ledger};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct CaseId {
    model: String,
    mode: u8,
}

struct Case {
    id: CaseId,
    features: BTreeSet<String>,
}

struct Aggregate {
    key: Json,
    insns: BTreeSet<String>,
    cases: BTreeMap<CaseId, bool>,
}

pub(crate) fn write_census(root: &Path, ledger: &Ledger) -> Result<Vec<PathBuf>, String> {
    let spec = specs::find_spec("x86").ok_or("x86 の spec が devtool 表にない")?;
    let model = (spec.build)();
    let cases = build_cases(&model);
    let aggregates = collect_aggregates(&model, &cases);

    let out_dir = root.join("target/specreqs/x86");
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{}: {e}", out_dir.display()))?;
    let census_path = out_dir.join("census.jsonl");
    let mut lines = vec![schema_line("specreqs.census/1")];
    for item in aggregates.values() {
        lines.push(render_aggregate(item));
    }
    write_lines(&census_path, &lines)?;

    update_encodings(ledger, &aggregates)?;
    let unmatched_path = out_dir.join("census-unmatched.jsonl");
    let mut unmatched = vec![schema_line("specreqs.census-unmatched/1")];
    for item in aggregates.values() {
        let covered = ledger.encodings.rows.iter().any(|row| {
            row.value
                .get("key")
                .is_some_and(|key| key_matches(&item.key, key))
        });
        if !covered {
            unmatched.push(render_aggregate(item));
        }
    }
    write_lines(&unmatched_path, &unmatched)?;
    Ok(vec![census_path, unmatched_path])
}

fn build_cases(model: &Model) -> Vec<Case> {
    let mut out = Vec::new();
    for def in &model.models {
        let features = model_features(model, &def.name);
        let mut modes = vec![16u8];
        if features.contains("i386") {
            modes.push(32);
        }
        if features.contains("lm") {
            modes.push(64);
        }
        for mode in modes {
            out.push(Case {
                id: CaseId {
                    model: def.name.clone(),
                    mode,
                },
                features: features.clone(),
            });
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

fn model_features(model: &Model, name: &str) -> BTreeSet<String> {
    fn resolve(
        model: &Model,
        name: &str,
        visiting: &mut BTreeSet<String>,
        out: &mut BTreeSet<String>,
    ) {
        if name.is_empty() || !visiting.insert(name.to_string()) {
            return;
        }
        if let Some(def) = model.models.iter().find(|def| def.name == name) {
            resolve(model, &def.parent, visiting, out);
            out.extend(def.add_features.iter().cloned());
            for remove in &def.remove_features {
                out.remove(remove);
            }
        }
        visiting.remove(name);
    }

    let mut out = BTreeSet::new();
    resolve(model, name, &mut BTreeSet::new(), &mut out);
    loop {
        let mut added = false;
        for feature in &model.features {
            if out.contains(&feature.name)
                && feature
                    .implies
                    .iter()
                    .any(|implied| out.insert(implied.clone()))
            {
                added = true;
            }
        }
        if !added {
            return out;
        }
    }
}

struct EvalCase<'a> {
    features: &'a BTreeSet<String>,
    mode: u8,
}

impl PredCtx for EvalCase<'_> {
    fn flag(&self, name: &str) -> bool {
        match name {
            "m64" => self.mode == 64,
            "opd_o16" => self.mode == 16,
            "opd_o32" => self.mode != 16,
            "adr_a16" => self.mode == 16,
            "adr_a32" => self.mode == 32,
            "adr_a64" => self.mode == 64,
            _ => self.features.contains(name),
        }
    }
}

fn collect_aggregates(model: &Model, cases: &[Case]) -> BTreeMap<String, Aggregate> {
    let mut out: BTreeMap<String, Aggregate> = BTreeMap::new();
    for map in &model.maps {
        for item in &map.items {
            let MapItem::Insn(opcode, insn) = item else {
                continue;
            };
            let key = encoding_key(&map.name, *opcode, insn);
            let entry = out
                .entry(ledger::canonical_json(&key))
                .or_insert_with(|| Aggregate {
                    key,
                    insns: BTreeSet::new(),
                    cases: BTreeMap::new(),
                });
            entry.insns.insert(insn.name.clone());
            for case in cases {
                if !key_applies_to_mode(&entry.key, case.id.mode) {
                    continue;
                }
                let ctx = EvalCase {
                    features: &case.features,
                    mode: case.id.mode,
                };
                let present = table_reachable(&map.name, &ctx) && insn.when.eval(&ctx);
                entry
                    .cases
                    .entry(case.id.clone())
                    .and_modify(|old| *old |= present)
                    .or_insert(present);
            }
        }
    }
    out
}

fn key_applies_to_mode(key: &Json, mode: u8) -> bool {
    match key.get("mode").and_then(Json::as_str) {
        Some("64") => mode == 64,
        Some("legacy") => mode != 64,
        _ => true,
    }
}

fn encoding_key(map_name: &str, opcode: u8, insn: &MapInsn) -> Json {
    let space = match map_name {
        "primary" => "one-byte",
        "map_0f" => "0f",
        "map_0f38" => "0f38",
        "map_0f3a" => "0f3a",
        "map_3dnow" => "3dnow-imm",
        "map_xop8" => "xop8",
        "map_xop9" => "xop9",
        "map_xopa" => "xopa",
        "map_apx" => "apx",
        "map_avx10" => "avx10",
        "map_avx10_6" => "avx10-6",
        other => other,
    };
    let layer = if insn.promoted || insn.evex.is_some() {
        "evex"
    } else if map_name.starts_with("map_xop") {
        // XOP 項目は VEX と同じ符号化フィールドを `vex` に入れて
        // 表すが、encoding key の layer は接頭辞空間側で分ける。
        "xop"
    } else if insn.vex.is_some() {
        "vex"
    } else {
        "legacy"
    };
    let pfx = match insn.pfx {
        PfxSel::P66 => "66",
        PfxSel::PF2 => "f2",
        PfxSel::PF3 => "f3",
        _ => "np",
    };
    let mut key = vec![
        ("space".into(), Json::Str(space.into())),
        ("opcode".into(), Json::Str(format!("{opcode:02x}"))),
        ("layer".into(), Json::Str(layer.into())),
        ("mandatory-prefix".into(), Json::Str(pfx.into())),
    ];
    if let Some(group) = insn.group {
        key.push(("group".into(), Json::Num(f64::from(group))));
    }
    if let Some(wsel) = insn.wsel {
        key.push(("w".into(), Json::Str(if wsel { "1" } else { "0" }.into())));
    }
    if let Some(l) = vex_l_value(insn) {
        key.push(("l".into(), Json::Str(l)));
    }
    let mut modrm = Vec::new();
    match insn.group_mod {
        Some(true) => modrm.push("mod=3".to_string()),
        Some(false) => modrm.push("mod!=3".to_string()),
        None => {}
    }
    if let Some(rm) = insn.group_rm {
        modrm.push(format!("rm={rm}"));
    }
    if !modrm.is_empty() {
        key.push(("modrm".into(), Json::Str(modrm.join(";"))));
    }
    if let Some(mode) = mode_constraint(&insn.when) {
        key.push(("mode".into(), Json::Str(mode.into())));
    }
    Json::Obj(key)
}

fn vex_l_value(insn: &MapInsn) -> Option<String> {
    if let Some(vex) = insn.vex {
        return match vex {
            VexL::Any => None,
            VexL::L0 => Some("0".into()),
            VexL::L1 => Some("1".into()),
        };
    }
    insn.evex.and_then(|mask| match mask {
        0b001 => Some("128".into()),
        0b010 => Some("256".into()),
        0b100 => Some("512".into()),
        0b111 => None,
        mask => Some(format!("mask{mask}")),
    })
}

fn mode_constraint(pred: &Pred) -> Option<&'static str> {
    match pred {
        Pred::Flag(name) if name == "m64" => Some("64"),
        Pred::Not(inner) if matches!(&**inner, Pred::Flag(name) if name == "m64") => Some("legacy"),
        Pred::All(items) => items.iter().find_map(mode_constraint),
        _ => None,
    }
}

fn table_reachable(map_name: &str, ctx: &EvalCase<'_>) -> bool {
    match map_name {
        "primary" | "map_apx" | "map_avx10" | "map_avx10_6" | "map_xop8" | "map_xop9"
        | "map_xopa" => true,
        "map_3dnow" => !ctx.flag("pop_cs") && (ctx.flag("dnow") || ctx.flag("dnowext")),
        _ => !ctx.flag("pop_cs"),
    }
}

fn render_aggregate(item: &Aggregate) -> String {
    let present = item.cases.values().filter(|present| **present).count();
    let decode = if present == item.cases.len() {
        "present"
    } else if present == 0 {
        "absent"
    } else {
        "conditional"
    };
    let cases = item
        .cases
        .iter()
        .map(|(id, present)| {
            Json::Obj(vec![
                ("model".into(), Json::Str(id.model.clone())),
                ("mode".into(), Json::Num(f64::from(id.mode))),
                ("present".into(), Json::Bool(*present)),
            ])
        })
        .collect();
    json::write_line(&Json::Obj(vec![
        ("key".into(), item.key.clone()),
        (
            "insns".into(),
            Json::Arr(item.insns.iter().cloned().map(Json::Str).collect()),
        ),
        ("decode".into(), Json::Str(decode.into())),
        ("cases".into(), Json::Arr(cases)),
    ]))
}

fn update_encodings(
    ledger: &Ledger,
    aggregates: &BTreeMap<String, Aggregate>,
) -> Result<(), String> {
    let mut lines = vec![schema_line(ledger::ENCODINGS_SCHEMA)];
    for row in &ledger.encodings.rows {
        let mut value = row.value.clone();
        if let Some(key) = value.get("key") {
            let mut outcomes = Vec::new();
            for item in aggregates.values() {
                if key_matches(&item.key, key) {
                    outcomes.extend(
                        item.cases
                            .iter()
                            .filter(|(case, _)| key_applies_to_mode(key, case.mode))
                            .map(|(_, present)| *present),
                    );
                }
            }
            let present = outcomes.iter().filter(|present| **present).count();
            let decode = if outcomes.is_empty() || present == 0 {
                "absent"
            } else if present == outcomes.len() {
                "present"
            } else {
                "conditional"
            };
            set_key(&mut value, "decode", Json::Str(decode.into()));
        }
        lines.push(json::write_line(&value));
    }
    write_lines(&ledger.dir.join("encodings.jsonl"), &lines)
}

fn key_matches(model_key: &Json, ledger_key: &Json) -> bool {
    for key in [
        "space",
        "opcode",
        "group",
        "layer",
        "mandatory-prefix",
        "w",
        "l",
        "modrm",
        "mode",
    ] {
        // model 側に判別子がない場合、その軸では粗い項目が細かい
        // ledger 行を包含する（例: x87 の mod による形の分岐は同一
        // MapInsn が兼ねる）のでマッチとみなす。両側にある場合だけ
        // 一致を要求する。
        if let (Some(want), Some(have)) = (ledger_key.get(key), model_key.get(key))
            && have != want
        {
            return false;
        }
    }
    true
}

fn set_key(v: &mut Json, key: &str, value: Json) {
    if let Json::Obj(kv) = v {
        if let Some((_, old)) = kv.iter_mut().find(|(name, _)| name == key) {
            *old = value;
        } else {
            kv.push((key.into(), value));
        }
    }
}

fn schema_line(schema: &str) -> String {
    json::write_line(&Json::Obj(vec![(
        "schema".into(),
        Json::Str(schema.into()),
    )]))
}

fn write_lines(path: &Path, lines: &[String]) -> Result<(), String> {
    std::fs::write(path, format!("{}\n", lines.join("\n")))
        .map_err(|e| format!("{}: {e}", path.display()))
}
