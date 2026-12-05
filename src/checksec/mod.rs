mod format;
mod model;
mod parser;

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::ColorMode;
use crate::should_use_color;

use self::format::{format_report, format_report_json, format_reports_json};
use self::parser::{analyze, has_elf_magic};

fn collect_elf_files_recursive(dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("failed to read directory {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect();
    entries.sort();

    for path in entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_elf_files_recursive(&path, files)?;
        } else if meta.is_file() && has_elf_magic(&path) {
            files.push(path);
        }
    }
    Ok(())
}

pub fn check(targets: Vec<String>, recursive: bool, json: bool, color: ColorMode) -> Result<()> {
    let batch_mode = recursive || targets.len() > 1;
    let mut resolved = Vec::new();

    for target in targets {
        let path = PathBuf::from(&target);
        if recursive {
            let meta = fs::metadata(&path)
                .with_context(|| format!("failed to inspect {}", path.display()))?;
            if meta.is_dir() {
                collect_elf_files_recursive(&path, &mut resolved)?;
            } else {
                resolved.push(path);
            }
        } else {
            resolved.push(path);
        }
    }

    let mut reports = Vec::with_capacity(resolved.len());
    for path in resolved {
        reports.push(analyze(&path)?);
    }

    if json {
        if batch_mode {
            println!("{}", format_reports_json(&reports));
        } else if let Some(report) = reports.first() {
            println!("{}", format_report_json(report));
        }
    } else {
        let use_color = should_use_color(color);
        for (idx, report) in reports.iter().enumerate() {
            if idx > 0 {
                println!();
            }
            print!("{}", format_report(report, use_color));
        }
    }
    Ok(())
}
