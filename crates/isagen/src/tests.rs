// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! ISADL コード生成器の単体テストである。

use super::*;
use crate::encoder::{encode_sim, sample_ops};
use polyisa_isadl::model::*;
use polyisa_isadl::pattern::Pattern;
use polyisa_isadl::pred::Pred;

fn model() -> Model {
    let mut m = Model::new();
    m.timing_classes.push("alu".to_string());
    m.formats.push(Format {
        name: "R".to_string(),
        fields: vec![],
        operands: vec![],
    });
    m.insns.push(Insn {
        name: "add".to_string(),
        format: "R".to_string(),
        pattern: Pattern::parse("0000000 ..... ..... 000 ..... 0110011").unwrap(),
        when: Pred::True,
        wheres: vec![],
        syntax: "add {rd}, {rs1}, {rs2}".to_string(),
        timing: "alu".to_string(),
    });
    m
}

#[test]
fn params_resolve_along_model_chain() {
    use polyisa_isadl::model::{ModelDef, ParamKind};
    let mut m = model();
    m.param(
        "bsf_zero_input",
        ParamKind::Enum(vec!["dest_unchanged".to_string(), "dest_zero".to_string()]),
        "dest_unchanged",
        "d",
    );
    let row = |name: &str, parent: &str, params: &[(&str, &str)]| ModelDef {
        timing: None,
        name: name.to_string(),
        parent: parent.to_string(),
        add_features: vec![],
        remove_features: vec![],
        params: params
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        ident: vec![],
    };
    // 宣言既定 → 根が dest_zero、中間は継承、葉が dest_unchanged に戻す。
    m.models
        .push(row("root", "", &[("bsf_zero_input", "dest_zero")]));
    m.models.push(row("mid", "root", &[]));
    m.models
        .push(row("leaf", "mid", &[("bsf_zero_input", "dest_unchanged")]));
    let g = generate(&m).unwrap();
    assert!(
        g.metadata
            .contains("\"root\" => Params { bsf_zero_input: 1 }"),
        "{}",
        g.metadata
    );
    assert!(
        g.metadata
            .contains("\"mid\" => Params { bsf_zero_input: 1 }")
    );
    assert!(
        g.metadata
            .contains("\"leaf\" => Params { bsf_zero_input: 0 }")
    );
    // 既定モデルは先頭（root）の解決値。
    assert!(
        g.metadata
            .contains("DEFAULT_PARAMS: Params = Params { bsf_zero_input: 1 }")
    );
    // `Params::default` は宣言の既定値。
    assert!(
        g.metadata
            .contains("fn default() -> Self { Params { bsf_zero_input: 0 } }")
    );
}

#[test]
fn model_timing_is_emitted() {
    let mut m = model();
    // `timing` 宣言のあるモデルは MODEL_TIMING に行が出る。
    m.models.push(ModelDef {
        timing: Some(ModelTiming {
            fidelity: "approx_uncalibrated".to_string(),
            engine: "inorder".to_string(),
            table: "slow_core".to_string(),
        }),
        name: "slow_core".to_string(),
        parent: String::new(),
        add_features: vec![],
        remove_features: vec![],
        params: vec![],
        ident: vec![],
    });
    // `timing` 宣言のないモデルは MODEL_TIMING に出ない。
    m.models.push(ModelDef {
        timing: None,
        name: "plain".to_string(),
        parent: String::new(),
        add_features: vec![],
        remove_features: vec![],
        params: vec![],
        ident: vec![],
    });
    let g = generate(&m).unwrap();
    assert!(
        g.metadata
            .contains("(\"slow_core\", \"approx_uncalibrated\", \"inorder\", \"slow_core\")"),
        "{}",
        g.metadata
    );
    // MODEL_TIMING の表本体に "plain" の行が無いことを確かめる
    //（MODELS や MODEL_DEFS には出るので表の範囲で切る）。
    let table = g
        .metadata
        .split("MODEL_TIMING")
        .nth(1)
        .and_then(|s| s.split("];").next())
        .unwrap_or("");
    assert!(!table.contains("plain"), "{table}");
}

#[test]
fn generates_all_parts() {
    let g = generate(&model()).unwrap();
    assert!(g.insn_type.contains("Add"));
    assert!(g.disassembler.contains("add {rd}"));
    assert!(g.metadata.contains("alu"));
    assert!(g.metadata.contains("FEATURES"));
    assert!(g.metadata.contains("MODELS"));
    assert!(g.encoder.contains("encode_add"));
}

#[test]
fn decoder_emits_mask_compare() {
    // ADD: funct7=0000000、funct3=000、opcode=0110011。
    let g = generate(&model()).unwrap();
    assert!(g.decoder.contains("0xfe00707f"));
    assert!(g.decoder.contains("0x33"));
    assert!(g.decoder.contains("Some(Insn::Add)"));
}

#[test]
fn decoder_supports_mixed_lengths() {
    let mut m = model();
    m.insns.push(Insn {
        name: "c_addi".to_string(),
        format: "R".to_string(),
        pattern: Pattern::parse("000. ..... ..... 01").unwrap(),
        when: Pred::True,
        wheres: vec![],
        syntax: "c.addi".to_string(),
        timing: "alu".to_string(),
    });
    let g = generate(&m).unwrap();
    assert!(g.decoder.contains("32 =>"));
    assert!(g.decoder.contains("16 =>"));
    assert!(g.decoder.contains("Some(Insn::CAddi)"));
}

#[test]
fn decoder_evaluates_where_clauses() {
    use polyisa_isadl::model::{FieldKind, WhereClause, WhereOp};
    let mut m = model();
    for (name, hi, lo) in [("rd", 11, 7), ("rs1", 19, 15), ("rs2", 24, 20)] {
        m.fields.push(Field {
            name: name.to_string(),
            kind: FieldKind::Bits { hi, lo },
        });
    }
    m.formats[0].fields = vec!["rd".to_string(), "rs1".to_string()];
    m.insns[0].wheres = vec![WhereClause {
        field: "rs2".to_string(),
        op: WhereOp::Eq,
        rhs: WhereRhs::Lit(0),
    }];
    let g = generate(&m).unwrap();
    assert!(g.decoder.contains("w_add_0 == 0x0"));
    assert!(g.decoder.contains("Some(Insn::Add)"));
}

#[test]
fn decoder_guards_when_with_xlen() {
    let mut m = model();
    m.insns.push(Insn {
        name: "c_jal".to_string(),
        format: "R".to_string(),
        pattern: Pattern::parse("001 ..... ..... 01").unwrap(),
        when: Pred::Not(Box::new(Pred::Flag("rv64".to_string()))),
        wheres: vec![],
        syntax: "c.jal".to_string(),
        timing: "alu".to_string(),
    });
    let g = generate(&m).unwrap();
    // モデル対応入口があり、`when` が `is_rv64` の式になる。
    assert!(
        g.decoder
            .contains("fn decode_model(word: u128, len: u32, is_rv64: bool)")
    );
    assert!(g.decoder.contains("!(is_rv64)"));
    assert!(g.decoder.contains("Some(Insn::CJal)"));
}

#[test]
fn decoder_accepts_feature_flag_with_feats() {
    // XLEN 以外の旗は `feats` のビット集合で受ける。
    let mut m = model();
    m.features.push(Feature {
        name: "m".to_string(),
        implies: vec![],
        conflicts: vec![],
    });
    m.insns[0].when = Pred::Flag("m".to_string());
    let g = generate(&m).unwrap();
    assert!(g.decoder.contains("pub const FEAT_M: u128 = 1u128 << 0;"));
    assert!(g.decoder.contains("(feats & FEAT_M != 0)"));
    // 旗だけのモデルでは `is_rv64` が未使用になる。
    assert!(g.decoder.contains("let _ = is_rv64;"));
    assert!(!g.decoder.contains("let _ = feats;"));
    assert!(
        g.decoder
            .contains("fn decode_model_ex(word: u128, len: u32, is_rv64: bool, feats: u128)")
    );
    // 互換用の入口は既定モデルの機能集合で拡張版に委譲する。
    assert!(
        g.decoder
            .contains("decode_model_ex(word, len, is_rv64, DEFAULT_FEATS)")
    );
}

#[test]
fn decoder_guards_overlapping_encodings_with_feature() {
    // 同じ符号化を `when` の肯定と否定で振り分ける（R6 の割り当て直しの形）。
    let mut m = model();
    m.features.push(Feature {
        name: "mips_r6".to_string(),
        implies: vec![],
        conflicts: vec![],
    });
    m.insns[0].when = Pred::Not(Box::new(Pred::Flag("mips_r6".to_string())));
    m.insns.push(Insn {
        name: "bovc_like".to_string(),
        format: "R".to_string(),
        pattern: Pattern::parse("0000000 ..... ..... 000 ..... 0110011").unwrap(),
        when: Pred::Flag("mips_r6".to_string()),
        wheres: vec![],
        syntax: "bovc_like".to_string(),
        timing: "alu".to_string(),
    });
    let g = generate(&m).unwrap();
    assert!(
        g.decoder
            .contains("pub const FEAT_MIPS_R6: u128 = 1u128 << 0;")
    );
    assert!(g.decoder.contains("(!(feats & FEAT_MIPS_R6 != 0))"));
    assert!(g.decoder.contains("(feats & FEAT_MIPS_R6 != 0)"));
}

#[test]
fn decoder_rejects_too_many_feature_flags() {
    let mut m = model();
    for i in 0..129u32 {
        m.features.push(Feature {
            name: format!("feat{i}"),
            implies: vec![],
            conflicts: vec![],
        });
        m.insns.push(Insn {
            name: format!("f{i}"),
            format: "R".to_string(),
            pattern: Pattern::parse(&format!("0{:07b}", i)).unwrap(),
            when: Pred::Flag(format!("feat{i}")),
            wheres: vec![],
            syntax: format!("f{i}"),
            timing: "alu".to_string(),
        });
    }
    assert!(matches!(generate(&m), Err(GenError::UnsupportedWhen(_))));
}

#[test]
fn operands_extracts_declared_fields() {
    use polyisa_isadl::model::FieldKind;
    let mut m = model();
    m.fields.push(Field {
        name: "rd".to_string(),
        kind: FieldKind::Bits { hi: 11, lo: 7 },
    });
    m.fields.push(Field {
        name: "rs1".to_string(),
        kind: FieldKind::Bits { hi: 19, lo: 15 },
    });
    m.formats[0].fields = vec!["rd".to_string(), "rs1".to_string()];
    let g = generate(&m).unwrap();
    assert!(g.operands.contains("pub struct OpsR"));
    assert!(g.operands.contains("pub fn ops_r"));
    assert!(g.operands.contains(">> 7"));
    assert!(g.operands.contains(">> 15"));
}

#[test]
fn ident_is_camel_case() {
    assert_eq!(to_ident("add"), "Add");
    assert_eq!(to_ident("fence_i"), "FenceI");
    assert_eq!(to_snake("fence_i"), "fence_i");
}

#[test]
fn invalid_model_fails() {
    let mut m = model();
    m.insns.push(Insn {
        name: "add2".to_string(),
        format: "R".to_string(),
        pattern: Pattern::parse("0000000 ..... ..... 000 ..... 0110011").unwrap(),
        when: Pred::True,
        wheres: vec![],
        syntax: "add".to_string(),
        timing: "alu".to_string(),
    });
    assert!(generate(&m).is_err());
}

#[test]
fn encoder_handles_word_boundary_fields() {
    // 16ビットの c.srli が 32 ビットの R 形式を共有する場合、rs1/rs2
    // のように語の外に出るフィールドは、語内のビットは語の内容と
    // 一致させ（bit15=1 が固定なら値は 1）、語外は 0 を要求する。
    let mut m = Model::new();
    m.timing_classes.push("alu".to_string());
    for (name, hi, lo) in [("rd", 11, 7), ("rs1", 19, 15), ("rs2", 24, 20)] {
        m.fields.push(Field {
            name: name.to_string(),
            kind: FieldKind::Bits { hi, lo },
        });
    }
    let gpr = |name: &str, access: Access| Operand {
        name: name.to_string(),
        field: None,
        regclass: Some("gpr".to_string()),
        access,
    };
    m.formats.push(Format {
        name: "R".to_string(),
        fields: vec!["rd".to_string(), "rs1".to_string(), "rs2".to_string()],
        operands: vec![
            gpr("rd", Access::Write),
            gpr("rs1", Access::Read),
            gpr("rs2", Access::Read),
        ],
    });
    m.insns.push(Insn {
        name: "c_srli".to_string(),
        format: "R".to_string(),
        pattern: Pattern::parse("100 0 00 ... ..... 01").unwrap(),
        when: Pred::True,
        wheres: vec![],
        syntax: "c.srli {rd}, {imm}".to_string(),
        timing: "alu".to_string(),
    });
    let fields: std::collections::BTreeMap<&str, &Field> =
        m.fields.iter().map(|f| (f.name.as_str(), f)).collect();
    // bit15 固定=1 なので rs1 の語内ビットは 1 でなければならない。
    assert!(encode_sim(&m.insns[0], &m.formats[0], &fields, &[0, 1, 0]));
    assert!(!encode_sim(&m.insns[0], &m.formats[0], &fields, &[0, 0, 0]));
    assert!(!encode_sim(&m.insns[0], &m.formats[0], &fields, &[0, 3, 0]));
    // 往復入力が採取できる。
    let cases = sample_ops(&m.insns[0], &m.formats[0], &fields, 2);
    assert!(!cases.is_empty());
    // 生成コードも語内ビットだけを比較する。
    let g = generate(&m).unwrap();
    assert!(g.encoder.contains("if v_1 >> 1 != 0 { return None; }"));
    assert!(g.encoder.contains("ENCODE_SKIPPED: &[&str] = &[\n]"));
}

#[test]
fn encoder_scatters_parts_fields() {
    // B 形式相当の分散即値: x = b31 ++ b7 ++ b30:25 ++ b11:8、v = x << 1。
    let mut m = Model::new();
    m.timing_classes.push("branch".to_string());
    for (name, hi, lo) in [("rs1", 19, 15), ("rs2", 24, 20)] {
        m.fields.push(Field {
            name: name.to_string(),
            kind: FieldKind::Bits { hi, lo },
        });
    }
    m.fields.push(Field {
        name: "imm_b".to_string(),
        kind: FieldKind::Parts {
            parts: vec![(31, 31), (7, 7), (30, 25), (11, 8)],
            zfill: 1,
        },
    });
    let gpr = |name: &str, access: Access| Operand {
        name: name.to_string(),
        field: None,
        regclass: Some("gpr".to_string()),
        access,
    };
    m.formats.push(Format {
        name: "B".to_string(),
        fields: vec!["rs1".to_string(), "rs2".to_string(), "imm_b".to_string()],
        operands: vec![
            gpr("rs1", Access::Read),
            gpr("rs2", Access::Read),
            Operand {
                name: "imm".to_string(),
                field: Some("imm_b".to_string()),
                regclass: None,
                access: Access::Read,
            },
        ],
    });
    m.insns.push(Insn {
        name: "beq".to_string(),
        format: "B".to_string(),
        pattern: Pattern::parse("....... ..... ..... 000 ..... 1100011").unwrap(),
        when: Pred::True,
        wheres: vec![],
        syntax: "beq {rs1}, {rs2}, {imm}".to_string(),
        timing: "branch".to_string(),
    });
    let fields: std::collections::BTreeMap<&str, &Field> =
        m.fields.iter().map(|f| (f.name.as_str(), f)).collect();
    // imm=8: x=4 → b11:8=0100 → bit10=1。rs1=1・rs2=2 で 0x0020_8463。
    assert!(encode_sim(&m.insns[0], &m.formats[0], &fields, &[1, 2, 8]));
    // 奇数の即値は zfill の検査で弾く。
    assert!(!encode_sim(&m.insns[0], &m.formats[0], &fields, &[1, 2, 9]));
    // 往復入力が採取でき、生成コードが分散の形を含む。
    assert!(!sample_ops(&m.insns[0], &m.formats[0], &fields, 1).is_empty());
    let g = generate(&m).unwrap();
    assert!(g.encoder.contains("if v_2 & 0x1 != 0 { return None; }"));
    assert!(
        g.encoder
            .contains("word |= (((x_2 >> 11) & 0x1) as u128) << 31;")
    );
    assert!(g.encoder.contains("word |= ((x_2 & 0xf) as u128) << 8;"));
}
