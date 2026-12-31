use super::parser::has_elf_magic;
use std::fs;
use std::path::{Path, PathBuf};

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
            } else if meta.is_file() {
                match has_elf_magic(&path) {
                    Ok(true) => files.push(path),
                    Ok(false) => {}
                    Err(err) => errors.push(format!("failed to read {}: {err}", path.display())),
                }
            }
        }

        for subdir in subdirs.into_iter().rev() {
            stack.push(subdir);
        }
    }
}

pub(super) fn resolve(
    targets: Vec<String>,
    recursive: bool,
    errors: &mut Vec<String>,
) -> Vec<PathBuf> {
    let mut resolved = Vec::new();
    for target in targets {
        let path = PathBuf::from(target);
        if recursive {
            match fs::metadata(&path) {
                Ok(meta) if meta.is_dir() => {
                    collect_elf_files_iterative(&path, &mut resolved, errors)
                }
                Ok(_) => resolved.push(path),
                Err(err) => errors.push(format!("failed to inspect {}: {err}", path.display())),
            }
        } else {
            resolved.push(path);
        }
    }
    resolved
}
