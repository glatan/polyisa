// Copyright (c) polyisa contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! 仕様要件台帳の検査・生成コマンド。

mod census;
mod covers;
mod junit;
mod ledger;
mod report;
mod traceability;

use std::path::{Path, PathBuf};

use ledger::Ledger;

pub(crate) fn run_specreqs(root: &Path) -> Result<(Vec<PathBuf>, Vec<String>), String> {
    let (ledger, hits, warnings) = load_with_covers(root, "x86")?;
    let path = traceability::write_traceability(&ledger, &hits)?;
    Ok((vec![path], warnings))
}

pub(crate) fn check_specreqs(root: &Path) -> Result<Vec<String>, String> {
    let (ledger, hits, warnings) = load_with_covers(root, "x86")?;
    traceability::check_traceability_fresh(&ledger, &hits)?;
    Ok(warnings)
}

pub(crate) fn run_census(root: &Path) -> Result<Vec<PathBuf>, String> {
    let (ledger, warnings) = ledger::load_validated(root, "x86")?;
    for warning in warnings {
        eprintln!("specreqs:census: 警告: {warning}");
    }
    census::write_census(root, &ledger)
}

pub(crate) fn run_report(
    root: &Path,
    junit_input: Option<&str>,
    sst_input: Option<&str>,
) -> Result<(Vec<PathBuf>, Vec<String>), String> {
    let (ledger, hits, warnings) = load_with_covers(root, "x86")?;
    report::write_report(root, junit_input, sst_input, &ledger, &hits, warnings)
}

fn load_with_covers(
    root: &Path,
    isa: &str,
) -> Result<(Ledger, Vec<covers::CoverHit>, Vec<String>), String> {
    let (ledger, warnings) = ledger::load_validated(root, isa)?;
    let (hits, errors) = covers::scan(root, &ledger);
    if errors.is_empty() {
        Ok((ledger, hits, warnings))
    } else {
        Err(errors.join("\n  "))
    }
}
