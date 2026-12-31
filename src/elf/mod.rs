pub(crate) mod model;
mod parser;
mod property;
mod scan;

use anyhow::Result;
use model::ElfReport;

#[derive(serde::Serialize)]
#[serde(untagged)]
pub(crate) enum Reports {
    Single(ElfReport),
    Batch(Vec<ElfReport>),
}

pub(crate) struct ScanResult {
    pub reports: Reports,
    pub errors: Vec<String>,
}

pub(crate) fn check(targets: Vec<String>, recursive: bool) -> Result<ScanResult> {
    if !recursive && targets.len() == 1 {
        return Ok(ScanResult {
            reports: Reports::Single(parser::analyze(&targets[0])?),
            errors: Vec::new(),
        });
    }
    let mut errors = Vec::new();
    let paths = scan::resolve(targets, recursive, &mut errors);
    let mut reports = Vec::with_capacity(paths.len());
    for path in paths {
        let result = parser::analyze(path);
        match result {
            Ok(report) => reports.push(report),
            Err(err) => errors.push(format!("{err:#}")),
        }
    }
    Ok(ScanResult {
        reports: Reports::Batch(reports),
        errors,
    })
}
