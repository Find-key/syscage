use std::path::{Path, PathBuf};
use std::process::Command;

pub fn output_dir() -> PathBuf {
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("syscage-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn source(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(format!("{name}.c"))
}

// Some host toolchains lack optional linker or CET flags.
pub fn compile(source: &Path, name: &str, flags: &[&str]) -> Option<PathBuf> {
    let binary = output_dir().join(name);
    let status = Command::new("cc")
        .arg(source)
        .args(flags)
        .arg("-o")
        .arg(&binary)
        .status()
        .expect("failed to start cc");
    status.success().then_some(binary)
}
