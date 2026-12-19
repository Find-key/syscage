mod format;
mod model;
mod parser;

use anyhow::{bail, Result};
use std::fs;
use std::path::{Path, PathBuf};

use crate::cli::ColorMode;
use crate::should_use_color;

use self::format::{format_report, format_report_json, format_reports_json};
use self::parser::{analyze, has_elf_magic};

fn collect_elf_files_iterative(root: &Path, files: &mut Vec<PathBuf>, errors: &mut Vec<String>) {
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                errors.push(format!("failed to read directory {}: {err}", dir.display()));
                continue;
            }
        };

        let mut entries = Vec::new();
        for entry in read_dir {
            match entry {
                Ok(entry) => entries.push(entry.path()),
                Err(err) => errors.push(format!(
                    "failed to read directory entry in {}: {err}",
                    dir.display()
                )),
            }
        }
        entries.sort();

        let mut subdirs = Vec::new();
        for path in entries {
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(err) => {
                    errors.push(format!("failed to inspect {}: {err}", path.display()));
                    continue;
                }
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                subdirs.push(path);
            } else if meta.is_file() && has_elf_magic(&path) {
                files.push(path);
            }
        }

        for subdir in subdirs.into_iter().rev() {
            stack.push(subdir);
        }
    }
}

pub fn check(targets: Vec<String>, recursive: bool, json: bool, color: ColorMode) -> Result<()> {
    let batch_mode = recursive || targets.len() > 1;
    let mut resolved = Vec::new();
    let mut errors = Vec::new();

    for target in targets {
        let path = PathBuf::from(&target);
        if recursive {
            match fs::metadata(&path) {
                Ok(meta) if meta.is_dir() => {
                    collect_elf_files_iterative(&path, &mut resolved, &mut errors);
                }
                Ok(_) => resolved.push(path),
                Err(err) => {
                    let message = format!("failed to inspect {}: {err}", path.display());
                    if batch_mode {
                        errors.push(message);
                    } else {
                        bail!(message);
                    }
                }
            }
        } else {
            resolved.push(path);
        }
    }

    let mut reports = Vec::with_capacity(resolved.len());
    for path in resolved {
        match analyze(&path) {
            Ok(report) => reports.push(report),
            Err(err) => {
                if batch_mode {
                    errors.push(format!("{err:#}"));
                } else {
                    return Err(err);
                }
            }
        }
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

    if !errors.is_empty() {
        bail!(
            "checksec completed with {} error(s):\n{}",
            errors.len(),
            errors.join("\n")
        );
    }

    Ok(())
}
