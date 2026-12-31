use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use syscage::strip_ansi;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn build_fixture(name: &str, flags: &[&str]) -> PathBuf {
    let output_dir = repo_root().join("target").join("check-fixtures");
    std::fs::create_dir_all(&output_dir).unwrap();

    let source = repo_root()
        .join("tests")
        .join("fixtures")
        .join("check_probe.c");
    let binary = output_dir.join(name);

    let mut command = Command::new("cc");
    command.arg(&source).arg("-o").arg(&binary);
    command.args(flags);

    let status = command.status().unwrap();
    assert!(status.success(), "failed to compile fixture {name}");

    binary
}

fn build_source_fixture(name: &str, source_code: &str, flags: &[&str]) -> PathBuf {
    let output_dir = repo_root().join("target").join("check-fixtures");
    std::fs::create_dir_all(&output_dir).unwrap();

    let source = output_dir.join(format!("{name}.c"));
    let binary = output_dir.join(name);
    std::fs::write(&source, source_code).unwrap();

    let mut command = Command::new("cc");
    command.arg(&source).arg("-o").arg(&binary);
    command.args(flags);

    let status = command.status().unwrap();
    assert!(status.success(), "failed to compile fixture {name}");

    binary
}

fn expected_host_arch() -> &'static str {
    if cfg!(target_arch = "x86_64") {
        "amd64-64-little"
    } else if cfg!(target_arch = "x86") {
        "i386-32-little"
    } else if cfg!(target_arch = "aarch64") {
        "aarch64-64-little"
    } else if cfg!(target_arch = "arm") {
        "arm-32-little"
    } else if cfg!(target_arch = "riscv64") {
        "riscv-64-little"
    } else {
        panic!("unsupported host architecture in regression test");
    }
}

fn run_check_with_args(binary: &Path, extra_args: &[&str]) -> String {
    let syscage = env!("CARGO_BIN_EXE_syscage");
    let output = Command::new(syscage)
        .arg("check")
        .args(extra_args)
        .arg(binary)
        .output()
        .unwrap();

    assert!(
        output.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn run_check(binary: &Path) -> String {
    run_check_with_args(binary, &["-v", "--color", "always"])
}

fn run_check_failure(path: &Path) -> String {
    let syscage = env!("CARGO_BIN_EXE_syscage");
    let output = Command::new(syscage)
        .arg("check")
        .arg(path)
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(1),
        "unexpected exit status for {}",
        path.display()
    );

    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_fixture_file(name: &str, data: &[u8]) -> PathBuf {
    let output_dir = repo_root().join("target").join("check-fixtures");
    std::fs::create_dir_all(&output_dir).unwrap();

    let path = output_dir.join(name);
    std::fs::write(&path, data).unwrap();
    path
}

fn write_minimal_elf(
    name: &str,
    class: u8,
    data_encoding: u8,
    machine: u16,
    elf_type: u16,
) -> PathBuf {
    let header_size = if class == 1 { 0x34 } else { 0x40 };
    let mut data = vec![0u8; header_size];
    data[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    data[4] = class;
    data[5] = data_encoding;
    data[6] = 1;

    let write_u16 = |buf: &mut [u8], offset: usize, value: u16| {
        let encoded = if data_encoding == 2 {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        buf[offset..offset + 2].copy_from_slice(&encoded);
    };
    let write_u32 = |buf: &mut [u8], offset: usize, value: u32| {
        let encoded = if data_encoding == 2 {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        };
        buf[offset..offset + 4].copy_from_slice(&encoded);
    };

    write_u16(&mut data, 0x10, elf_type);
    write_u16(&mut data, 0x12, machine);
    write_u32(&mut data, 0x14, 1);

    let ehsize_offset = if class == 1 { 0x28 } else { 0x34 };
    write_u16(&mut data, ehsize_offset, header_size as u16);

    write_fixture_file(name, &data)
}

fn parse_report(output: &str) -> HashMap<String, String> {
    strip_ansi(output)
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect()
}

fn check_report(path: &Path) -> HashMap<String, String> {
    parse_report(&run_check(path))
}

fn assert_has_color(output: &str, color: &str, text: &str) {
    assert!(
        output.contains(&format!("{color}{text}\u{1b}[0m")),
        "missing colorized value {text} in output:\n{output}"
    );
}

#[test]
fn hardened_binary_reports_expected_protections() {
    let binary = build_fixture(
        "hardened",
        &[
            "-O2",
            "-D_FORTIFY_SOURCE=2",
            "-fstack-protector-all",
            "-fPIE",
            "-pie",
            "-Wl,-z,relro,-z,now",
        ],
    );
    let output = run_check(&binary);
    let report = parse_report(&output);

    assert_eq!(report.get("Arch").unwrap(), expected_host_arch());
    assert_eq!(report.get("RELRO").unwrap(), "Full RELRO");
    assert!(report.contains_key("SHSTK"));
    assert!(report.contains_key("IBT"));
    assert_eq!(report.get("Canary").unwrap(), "Enabled");
    assert_eq!(report.get("NX").unwrap(), "Enabled");
    assert_eq!(report.get("PIE").unwrap(), "Enabled");
    assert_eq!(report.get("FORTIFY").unwrap(), "Enabled");
    assert_has_color(&output, "\u{1b}[32m", "Full RELRO");
    assert_has_color(&output, "\u{1b}[32m", "Enabled");
}

#[test]
fn static_hardened_binary_reports_local_canary_and_fortify() {
    let binary = build_fixture(
        "static-hardened",
        &[
            "-O2",
            "-D_FORTIFY_SOURCE=2",
            "-fstack-protector-all",
            "-static",
            "-no-pie",
            "-Wl,-z,relro,-z,now",
        ],
    );
    let report = check_report(&binary);

    assert_eq!(report.get("Canary").unwrap(), "Enabled");
    assert_eq!(report.get("FORTIFY").unwrap(), "Enabled");
    assert_eq!(report.get("NX").unwrap(), "Enabled");
    assert!(report.get("PIE").unwrap().starts_with("Disabled (base 0x"));
}

#[test]
fn partial_relro_binary_is_yellow() {
    let binary = build_fixture(
        "partial-relro",
        &[
            "-O2",
            "-fstack-protector-all",
            "-fPIE",
            "-pie",
            "-Wl,-z,relro,-z,lazy",
        ],
    );
    let output = run_check(&binary);
    let report = parse_report(&output);

    assert_eq!(report.get("RELRO").unwrap(), "Partial RELRO");
    assert_has_color(&output, "\u{1b}[33m", "Partial RELRO");
}

#[test]
fn relaxed_binary_reports_disabled_protections_and_base() {
    let binary = build_fixture(
        "relaxed",
        &[
            "-O0",
            "-fno-stack-protector",
            "-no-pie",
            "-U_FORTIFY_SOURCE",
            "-Wl,-z,norelro",
            "-Wl,-z,execstack",
        ],
    );
    let output = run_check(&binary);
    let report = parse_report(&output);

    assert_eq!(report.get("RELRO").unwrap(), "No RELRO");
    assert!(report.contains_key("SHSTK"));
    assert!(report.contains_key("IBT"));
    assert_eq!(report.get("Canary").unwrap(), "Disabled");
    assert_eq!(report.get("NX").unwrap(), "Disabled");
    assert!(report.get("PIE").unwrap().starts_with("Disabled (base 0x"));
    assert_eq!(report.get("FORTIFY").unwrap(), "Disabled");
    assert_has_color(&output, "\u{1b}[31m", "No RELRO");
}

#[test]
fn rpath_and_runpath_are_reported_independently() {
    let rpath_binary = build_fixture(
        "rpath",
        &["-Wl,--disable-new-dtags,-rpath,/tmp/syscage-rpath"],
    );
    let runpath_binary = build_fixture("runpath", &["-Wl,-rpath,/tmp/syscage-runpath"]);

    let rpath_output = run_check(&rpath_binary);
    let runpath_output = run_check(&runpath_binary);
    let rpath_report = parse_report(&rpath_output);
    let runpath_report = parse_report(&runpath_output);

    assert_eq!(rpath_report.get("RPATH").unwrap(), "Enabled");
    assert_eq!(rpath_report.get("RUNPATH").unwrap(), "Disabled");
    assert_eq!(runpath_report.get("RPATH").unwrap(), "Disabled");
    assert_eq!(runpath_report.get("RUNPATH").unwrap(), "Enabled");
    assert!(rpath_output.contains("RPATH:         \u{1b}[31mEnabled\u{1b}[0m"));
    assert!(rpath_output.contains("RUNPATH:       \u{1b}[32mDisabled\u{1b}[0m"));
    assert!(runpath_output.contains("RPATH:         \u{1b}[32mDisabled\u{1b}[0m"));
    assert!(runpath_output.contains("RUNPATH:       \u{1b}[31mEnabled\u{1b}[0m"));
}

#[test]
fn stripped_binary_is_reported() {
    let binary = build_fixture("stripped", &["-O2"]);
    let status = Command::new("strip").arg(&binary).status().unwrap();
    assert!(status.success(), "failed to strip fixture");

    let report = parse_report(&run_check(&binary));
    assert_eq!(report.get("Stripped").unwrap(), "Enabled");
}

#[test]
fn cet_enabled_binary_reports_shstk_and_ibt_when_toolchain_supports_it() {
    let output_dir = repo_root().join("target").join("check-fixtures");
    std::fs::create_dir_all(&output_dir).unwrap();
    let binary = output_dir.join("cet-enabled");
    let source = repo_root()
        .join("tests")
        .join("fixtures")
        .join("check_probe.c");

    let status = Command::new("cc")
        .arg(&source)
        .arg("-O2")
        .arg("-fcf-protection=full")
        .arg("-mshstk")
        .arg("-o")
        .arg(&binary)
        .status()
        .unwrap();

    if !status.success() {
        return;
    }

    let report = parse_report(&run_check(&binary));
    assert_eq!(report.get("IBT").unwrap(), "Marked");
    assert_eq!(report.get("SHSTK").unwrap(), "Marked");
}

#[test]
fn fake_canary_symbol_does_not_trigger_enabled_report() {
    let binary = build_source_fixture(
        "fake-canary",
        "void __stack_chk_fail(void) {}\nint main(void) { return 0; }\n",
        &[
            "-O0",
            "-fno-stack-protector",
            "-no-pie",
            "-U_FORTIFY_SOURCE",
            "-Wl,-z,norelro",
        ],
    );

    let report = parse_report(&run_check(&binary));
    assert_eq!(report.get("Canary").unwrap(), "Disabled");
}

#[test]
fn fake_fortify_symbol_does_not_trigger_enabled_report() {
    let binary = build_source_fixture(
        "fake-fortify",
        "int innocent_chk(void) { return 0; }\nint main(void) { return innocent_chk(); }\n",
        &[
            "-O0",
            "-fno-stack-protector",
            "-no-pie",
            "-U_FORTIFY_SOURCE",
            "-Wl,-z,norelro",
        ],
    );

    let report = parse_report(&run_check(&binary));
    assert_eq!(report.get("FORTIFY").unwrap(), "Disabled");
}

#[test]
fn explicit_no_cet_flags_report_disabled_features() {
    let output_dir = repo_root().join("target").join("check-fixtures");
    std::fs::create_dir_all(&output_dir).unwrap();
    let source = output_dir.join("no-cet.c");
    let binary = output_dir.join("no-cet");
    std::fs::write(&source, "int main(void) { return 0; }\n").unwrap();

    let status = Command::new("cc")
        .arg(&source)
        .args([
            "-O0",
            "-fcf-protection=none",
            "-mno-shstk",
            "-fno-stack-protector",
            "-no-pie",
            "-Wl,-z,norelro",
        ])
        .arg("-o")
        .arg(&binary)
        .status()
        .unwrap();
    if !status.success() {
        return;
    }

    let report = parse_report(&run_check(&binary));
    assert!(matches!(
        report.get("SHSTK").map(String::as_str),
        Some("Cleared" | "Not Declared")
    ));
    assert!(matches!(
        report.get("IBT").map(String::as_str),
        Some("Cleared" | "Not Declared")
    ));
}

#[test]
fn host_pie_executable_is_reported_consistently() {
    let path = Path::new("/bin/ls");
    if !path.exists() {
        return;
    }

    let report = check_report(path);
    assert_eq!(report.get("Arch").unwrap(), expected_host_arch());
    assert_eq!(report.get("NX").unwrap(), "Enabled");
    assert_eq!(report.get("PIE").unwrap(), "Enabled");
    assert!(matches!(
        report.get("Stripped").map(String::as_str),
        Some("Enabled" | "Disabled")
    ));
}

#[test]
fn host_shared_object_is_reported_consistently() {
    let path = Path::new("/lib/x86_64-linux-gnu/libc.so.6");
    if !path.exists() {
        return;
    }

    let report = check_report(path);
    assert_eq!(report.get("Arch").unwrap(), "amd64-64-little");
    assert_eq!(report.get("NX").unwrap(), "Enabled");
    assert!(matches!(
        report.get("PIE").map(String::as_str),
        Some("Enabled" | "DSO")
    ));
    assert!(matches!(
        report.get("Stripped").map(String::as_str),
        Some("Enabled" | "Disabled")
    ));
}

#[test]
fn non_elf_attachment_is_rejected_without_execution() {
    let path = write_fixture_file("not-elf.bin", b"#!/bin/sh\necho pwned\n");
    let stderr = run_check_failure(&path);

    assert!(stderr.contains("is not an ELF file") || stderr.contains("failed to parse"));
}

#[test]
fn sparse_inputs_respect_the_size_limit_without_reading_non_elf_payloads() {
    let path = write_fixture_file("large-sparse.bin", b"data");
    let file = std::fs::File::options().write(true).open(&path).unwrap();
    let limit = 512 * 1024 * 1024;
    file.set_len(limit).unwrap();
    assert!(run_check_failure(&path).contains("is not an ELF file"));
    file.set_len(limit + 1).unwrap();
    assert!(run_check_failure(&path).contains("too large"));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn truncated_elf_attachment_is_rejected_gracefully() {
    let path = write_fixture_file(
        "truncated-elf.bin",
        &[0x7f, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00],
    );
    let stderr = run_check_failure(&path);

    assert!(stderr.contains("failed to parse"));
}

#[test]
fn minimal_elf_header_is_handled_without_panic() {
    let mut data = vec![0u8; 0x40];
    data[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    data[4] = 2;
    data[5] = 1;
    data[6] = 1;
    let path = write_fixture_file("corrupted-elf.bin", &data);
    let output = run_check(&path);
    let report = parse_report(&output);

    assert!(report.contains_key("Arch"));
    assert!(report.contains_key("RELRO"));
    assert!(report.contains_key("NX"));
}

#[test]
fn synthetic_arch_headers_cover_multiple_architectures() {
    let cases = [
        ("arch-i386.bin", 1, 1, 3u16, "i386-32-little"),
        ("arch-aarch64.bin", 2, 1, 183u16, "aarch64-64-little"),
        ("arch-arm.bin", 1, 1, 40u16, "arm-32-little"),
        ("arch-riscv.bin", 2, 1, 243u16, "riscv-64-little"),
        ("arch-mips-be.bin", 1, 2, 8u16, "MIPS-32-big"),
    ];

    for (name, class, data_encoding, machine, expected_arch) in cases {
        let path = write_minimal_elf(name, class, data_encoding, machine, 2);
        let report = check_report(&path);
        assert_eq!(
            report.get("Arch").unwrap(),
            expected_arch,
            "failed for {name}"
        );
    }
}

#[test]
fn shared_library_without_interp_reports_dso() {
    let lib = build_source_fixture(
        "sample-dso.so",
        "int add_one(int x) { return x + 1; }\n",
        &["-shared", "-fPIC", "-O2"],
    );
    let output = run_check(&lib);
    let report = parse_report(&output);

    assert_eq!(report.get("PIE").unwrap(), "DSO");
    assert_has_color(&output, "\u{1b}[32m", "DSO");
}

#[test]
fn static_stripped_binary_reports_unknown_canary_and_fortify() {
    let binary = build_fixture("static-stripped", &["-O2", "-static", "-no-pie"]);
    let status = Command::new("strip").arg(&binary).status().unwrap();
    assert!(status.success(), "failed to strip static fixture");

    let report = check_report(&binary);
    assert_eq!(report.get("Stripped").unwrap(), "Enabled");
    assert_eq!(report.get("Canary").unwrap(), "Unknown");
    assert_eq!(report.get("FORTIFY").unwrap(), "Unknown");
}

#[test]
fn sectionless_elf_still_detects_cet_from_pt_note() {
    let output_dir = repo_root().join("target").join("check-fixtures");
    std::fs::create_dir_all(&output_dir).unwrap();
    let binary = output_dir.join("cet-pt-note-src");
    let source = repo_root()
        .join("tests")
        .join("fixtures")
        .join("check_probe.c");

    let status = Command::new("cc")
        .arg(&source)
        .arg("-O2")
        .arg("-fcf-protection=full")
        .arg("-mshstk")
        .arg("-o")
        .arg(&binary)
        .status()
        .unwrap();
    if !status.success() {
        return;
    }

    let mut bytes = std::fs::read(&binary).unwrap();
    // Wipe ELF64 section header table pointer and counts: e_shoff (0x28..0x30), e_shentsize/e_shnum/e_shstrndx (0x3a..0x40)
    bytes[0x28..0x30].fill(0);
    bytes[0x3a..0x40].fill(0);
    let sectionless = write_fixture_file("cet-sectionless", &bytes);

    let report = check_report(&sectionless);
    assert_eq!(report.get("IBT").unwrap(), "Marked");
    assert_eq!(report.get("SHSTK").unwrap(), "Marked");
}

#[test]
fn wx_segment_without_read_bit_is_reported_as_rwx() {
    // Minimal ELF64 with one PT_LOAD program header having PF_W | PF_X (6)
    let mut data = vec![0u8; 0x40 + 0x38];
    data[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    data[4] = 2; // ELFCLASS64
    data[5] = 1; // ELFDATA2LSB
    data[6] = 1; // EV_CURRENT
    data[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    data[0x12..0x14].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    data[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    data[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
    data[0x34..0x36].copy_from_slice(&0x40u16.to_le_bytes()); // e_ehsize
    data[0x36..0x38].copy_from_slice(&0x38u16.to_le_bytes()); // e_phentsize
    data[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    let ph = &mut data[0x40..0x78];
    ph[0x00..0x04].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    ph[0x04..0x08].copy_from_slice(&3u32.to_le_bytes()); // PF_W (2) | PF_X (1), no PF_R (4)
    ph[0x10..0x18].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
    ph[0x20..0x28].copy_from_slice(&0x78u64.to_le_bytes()); // p_filesz
    ph[0x28..0x30].copy_from_slice(&0x78u64.to_le_bytes()); // p_memsz
    ph[0x30..0x38].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    let path = write_fixture_file("wx-only-segment.bin", &data);
    let output = run_check(&path);
    let report = parse_report(&output);
    assert_eq!(report.get("RWX").unwrap(), "Enabled");
    assert!(output.contains("RWX:           \u{1b}[31mEnabled\u{1b}[0m"));
}

#[test]
fn piped_stdout_disables_color_by_default_and_supports_json() {
    let binary = build_fixture("json-and-color", &["-O2", "-fPIE", "-pie"]);

    let auto_output = run_check_with_args(&binary, &[]);
    assert!(!auto_output.contains('\u{1b}'));

    let no_color_output = run_check_with_args(&binary, &["--no-color"]);
    assert!(!no_color_output.contains('\u{1b}'));

    let json_output = run_check_with_args(&binary, &["--json"]);
    let report: serde_json::Value = serde_json::from_str(&json_output).unwrap();
    let arch = &report["arch"];
    let machine = arch["machine"].as_str().unwrap();
    let machine = if machine == "x86_64" {
        "amd64"
    } else {
        machine
    };
    assert_eq!(
        format!(
            "{machine}-{}-{}",
            arch["bits"],
            arch["endian"].as_str().unwrap()
        ),
        expected_host_arch()
    );
    assert_eq!(report["hardening"]["nx"], true);
    assert_eq!(report["hardening"]["pie"], "enabled");
    assert_eq!(
        report["hardening"].get("pie_base"),
        Some(&serde_json::Value::Null)
    );
}

#[test]
fn non_regular_file_is_rejected_before_reading() {
    let stderr = run_check_failure(&repo_root());
    assert!(stderr.contains("is not a regular file"));
}

#[test]
fn cli_version_matches_cargo_package_version() {
    let syscage = env!("CARGO_BIN_EXE_syscage");
    let output = Command::new(syscage).arg("--version").output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn check_supports_multi_file_and_recursive_directory_scan() {
    let scan_root = repo_root()
        .join("target")
        .join("check-fixtures")
        .join(format!("batch-scan-{}", std::process::id()));
    let nested = scan_root.join("nested");
    let _ = std::fs::remove_dir_all(&scan_root);
    std::fs::create_dir_all(&nested).unwrap();

    let bin_a = build_fixture("batch-a", &["-O2", "-fPIE", "-pie"]);
    let bin_b = build_fixture("batch-b", &["-O0", "-no-pie"]);
    let target_a = scan_root.join("bin_a");
    let target_b = nested.join("bin_b");
    std::fs::copy(&bin_a, &target_a).unwrap();
    std::fs::copy(&bin_b, &target_b).unwrap();
    std::fs::write(scan_root.join("readme.txt"), b"not an elf file").unwrap();

    let syscage = env!("CARGO_BIN_EXE_syscage");
    let multi_json = Command::new(syscage)
        .args(["check", "--json"])
        .arg(&target_a)
        .arg(&target_b)
        .output()
        .unwrap();
    assert!(multi_json.status.success());
    let reports: Vec<serde_json::Value> = serde_json::from_slice(&multi_json.stdout).unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0]["file"], target_a.to_str().unwrap());
    assert_eq!(reports[1]["file"], target_b.to_str().unwrap());

    let recursive_json = Command::new(syscage)
        .args(["check", "-r", "--json"])
        .arg(&scan_root)
        .output()
        .unwrap();
    assert!(recursive_json.status.success());
    let recursive: Vec<serde_json::Value> = serde_json::from_slice(&recursive_json.stdout).unwrap();
    assert_eq!(recursive, reports);
    for (path, batch_report) in [&target_a, &target_b].into_iter().zip(reports) {
        let single: serde_json::Value =
            serde_json::from_str(&run_check_with_args(path, &["-jv", "--color", "always"]))
                .unwrap();
        assert_eq!(single, batch_report);
    }

    let _ = std::fs::remove_dir_all(&scan_root);
}

#[test]
fn aarch64_pac_and_bti_are_detected_from_gnu_property_note() {
    // Minimal ELF64 AArch64 with a single PT_NOTE containing NT_GNU_PROPERTY_TYPE_0
    // and GNU_PROPERTY_AARCH64_FEATURE_1_AND = BTI (1) | PAC (2) = 3.
    let mut note_bytes = Vec::new();
    note_bytes.extend_from_slice(&4u32.to_le_bytes()); // n_namesz ("GNU\0")
    note_bytes.extend_from_slice(&16u32.to_le_bytes()); // n_descsz (property header + u32 + 4B pad)
    note_bytes.extend_from_slice(&5u32.to_le_bytes()); // NT_GNU_PROPERTY_TYPE_0
    note_bytes.extend_from_slice(b"GNU\0");
    note_bytes.extend_from_slice(&0xc000_0000u32.to_le_bytes()); // GNU_PROPERTY_AARCH64_FEATURE_1_AND
    note_bytes.extend_from_slice(&4u32.to_le_bytes()); // pr_datasz
    note_bytes.extend_from_slice(&3u32.to_le_bytes()); // BTI | PAC
    note_bytes.extend_from_slice(&0u32.to_le_bytes()); // 8-byte alignment padding

    let note_offset = 0x40 + 0x38;
    let mut data = vec![0u8; note_offset];
    data[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    data[4] = 2; // ELFCLASS64
    data[5] = 1; // ELFDATA2LSB
    data[6] = 1; // EV_CURRENT
    data[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    data[0x12..0x14].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    data[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    data[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
    data[0x34..0x36].copy_from_slice(&0x40u16.to_le_bytes()); // e_ehsize
    data[0x36..0x38].copy_from_slice(&0x38u16.to_le_bytes()); // e_phentsize
    data[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    let ph = &mut data[0x40..0x78];
    ph[0x00..0x04].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
    ph[0x04..0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
    ph[0x08..0x10].copy_from_slice(&(note_offset as u64).to_le_bytes()); // p_offset
    ph[0x20..0x28].copy_from_slice(&(note_bytes.len() as u64).to_le_bytes()); // p_filesz
    ph[0x28..0x30].copy_from_slice(&(note_bytes.len() as u64).to_le_bytes()); // p_memsz
    ph[0x30..0x38].copy_from_slice(&8u64.to_le_bytes()); // p_align

    data.extend_from_slice(&note_bytes);
    let path = write_fixture_file("aarch64-pac-bti.bin", &data);
    let report = check_report(&path);

    assert_eq!(report.get("Arch").unwrap(), "aarch64-64-little");
    assert_eq!(report.get("PAC").unwrap(), "Marked");
    assert_eq!(report.get("BTI").unwrap(), "Marked");
    assert_eq!(report.get("SHSTK").unwrap(), "N/A");
    assert_eq!(report.get("IBT").unwrap(), "N/A");
}

#[test]
fn conflicting_flags_return_usage_errors_across_subcommands() {
    let syscage = env!("CARGO_BIN_EXE_syscage");
    for args in [
        &["check", "--color", "always", "--no-color", "/bin/ls"][..],
        &["--no-color", "check", "--color", "always", "/bin/ls"],
        &["-v", "trace", "-q", "/bin/true"],
    ] {
        let output = Command::new(syscage).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(output.stderr.starts_with(b"error:"));
    }
}

fn build_gnu_property_note(property_type: u32, data: &[u8]) -> Vec<u8> {
    let mut desc = Vec::new();
    desc.extend_from_slice(&property_type.to_le_bytes());
    desc.extend_from_slice(&(data.len() as u32).to_le_bytes());
    desc.extend_from_slice(data);
    while desc.len() % 8 != 0 {
        desc.push(0);
    }

    let mut note = Vec::new();
    note.extend_from_slice(&4u32.to_le_bytes()); // n_namesz ("GNU\0")
    note.extend_from_slice(&(desc.len() as u32).to_le_bytes()); // n_descsz
    note.extend_from_slice(&5u32.to_le_bytes()); // NT_GNU_PROPERTY_TYPE_0
    note.extend_from_slice(b"GNU\0");
    note.extend_from_slice(&desc);
    note
}

#[derive(Clone, Copy)]
enum GnuPropertyLayout {
    OnlyPtNote,
    OnlyPtGnuProperty,
    BothPtNoteAndPtGnuProperty,
    OnlySectionHeader,
}

fn write_elf64_with_gnu_property_layout(
    name: &str,
    machine: u16,
    note_bytes: &[u8],
    layout: GnuPropertyLayout,
) -> PathBuf {
    const PT_NOTE: u32 = 4;
    const PT_GNU_PROPERTY: u32 = 0x6474_e553;
    const SHT_STRTAB: u32 = 3;
    const SHT_NOTE: u32 = 7;

    match layout {
        GnuPropertyLayout::OnlyPtNote
        | GnuPropertyLayout::OnlyPtGnuProperty
        | GnuPropertyLayout::BothPtNoteAndPtGnuProperty => {
            let ph_types: &[u32] = match layout {
                GnuPropertyLayout::OnlyPtNote => &[PT_NOTE],
                GnuPropertyLayout::OnlyPtGnuProperty => &[PT_GNU_PROPERTY],
                GnuPropertyLayout::BothPtNoteAndPtGnuProperty => &[PT_NOTE, PT_GNU_PROPERTY],
                GnuPropertyLayout::OnlySectionHeader => unreachable!(),
            };
            let note_offset = 0x40 + 0x38 * ph_types.len();
            let mut data = vec![0u8; note_offset];
            data[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
            data[4] = 2; // ELFCLASS64
            data[5] = 1; // ELFDATA2LSB
            data[6] = 1; // EV_CURRENT
            data[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
            data[0x12..0x14].copy_from_slice(&machine.to_le_bytes());
            data[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
            data[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes()); // e_phoff
            data[0x34..0x36].copy_from_slice(&0x40u16.to_le_bytes()); // e_ehsize
            data[0x36..0x38].copy_from_slice(&0x38u16.to_le_bytes()); // e_phentsize
            data[0x38..0x3a].copy_from_slice(&(ph_types.len() as u16).to_le_bytes());

            for (idx, &p_type) in ph_types.iter().enumerate() {
                let start = 0x40 + idx * 0x38;
                let ph = &mut data[start..start + 0x38];
                ph[0x00..0x04].copy_from_slice(&p_type.to_le_bytes());
                ph[0x04..0x08].copy_from_slice(&4u32.to_le_bytes()); // PF_R
                ph[0x08..0x10].copy_from_slice(&(note_offset as u64).to_le_bytes());
                ph[0x20..0x28].copy_from_slice(&(note_bytes.len() as u64).to_le_bytes());
                ph[0x28..0x30].copy_from_slice(&(note_bytes.len() as u64).to_le_bytes());
                ph[0x30..0x38].copy_from_slice(&8u64.to_le_bytes()); // p_align
            }
            data.extend_from_slice(note_bytes);
            write_fixture_file(name, &data)
        }
        GnuPropertyLayout::OnlySectionHeader => {
            let shstrtab = b"\0.shstrtab\0.note.gnu.property\0";
            let note_offset = 0x40usize;
            let shstrtab_offset = note_offset + note_bytes.len();
            let shoff_raw = shstrtab_offset + shstrtab.len();
            let shoff = (shoff_raw + 7) & !7;

            let mut data = vec![0u8; shoff + 3 * 0x40];
            data[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
            data[4] = 2; // ELFCLASS64
            data[5] = 1; // ELFDATA2LSB
            data[6] = 1; // EV_CURRENT
            data[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
            data[0x12..0x14].copy_from_slice(&machine.to_le_bytes());
            data[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
            data[0x28..0x30].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
            data[0x34..0x36].copy_from_slice(&0x40u16.to_le_bytes()); // e_ehsize
            data[0x3a..0x3c].copy_from_slice(&0x40u16.to_le_bytes()); // e_shentsize
            data[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
            data[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx

            data[note_offset..note_offset + note_bytes.len()].copy_from_slice(note_bytes);
            data[shstrtab_offset..shstrtab_offset + shstrtab.len()].copy_from_slice(shstrtab);

            // Section 1: .shstrtab
            let sh1 = &mut data[shoff + 0x40..shoff + 0x80];
            sh1[0x00..0x04].copy_from_slice(&1u32.to_le_bytes()); // sh_name
            sh1[0x04..0x08].copy_from_slice(&SHT_STRTAB.to_le_bytes());
            sh1[0x18..0x20].copy_from_slice(&(shstrtab_offset as u64).to_le_bytes());
            sh1[0x20..0x28].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
            sh1[0x30..0x38].copy_from_slice(&1u64.to_le_bytes()); // sh_addralign

            // Section 2: .note.gnu.property
            let sh2 = &mut data[shoff + 0x80..shoff + 0xc0];
            sh2[0x00..0x04].copy_from_slice(&11u32.to_le_bytes()); // sh_name
            sh2[0x04..0x08].copy_from_slice(&SHT_NOTE.to_le_bytes());
            sh2[0x18..0x20].copy_from_slice(&(note_offset as u64).to_le_bytes());
            sh2[0x20..0x28].copy_from_slice(&(note_bytes.len() as u64).to_le_bytes());
            sh2[0x30..0x38].copy_from_slice(&8u64.to_le_bytes()); // sh_addralign

            write_fixture_file(name, &data)
        }
    }
}

#[test]
fn gnu_property_layouts_agree_for_aarch64_and_x86_64() {
    let layouts = [
        ("pt-note", GnuPropertyLayout::OnlyPtNote),
        ("pt-gnu-property", GnuPropertyLayout::OnlyPtGnuProperty),
        (
            "both-headers",
            GnuPropertyLayout::BothPtNoteAndPtGnuProperty,
        ),
        ("section-only", GnuPropertyLayout::OnlySectionHeader),
    ];

    let aarch64_note = build_gnu_property_note(0xc000_0000, &3u32.to_le_bytes());
    let x86_note = build_gnu_property_note(0xc000_0002, &3u32.to_le_bytes());

    for (label, layout) in layouts {
        let aarch64_path = write_elf64_with_gnu_property_layout(
            &format!("aarch64-prop-{label}.bin"),
            183,
            &aarch64_note,
            layout,
        );
        let aarch64_report = check_report(&aarch64_path);
        assert_eq!(
            aarch64_report.get("PAC").unwrap(),
            "Marked",
            "aarch64 PAC mismatch for {label}"
        );
        assert_eq!(
            aarch64_report.get("BTI").unwrap(),
            "Marked",
            "aarch64 BTI mismatch for {label}"
        );

        let x86_path = write_elf64_with_gnu_property_layout(
            &format!("x86-prop-{label}.bin"),
            62,
            &x86_note,
            layout,
        );
        let x86_report = check_report(&x86_path);
        assert_eq!(
            x86_report.get("SHSTK").unwrap(),
            "Marked",
            "x86 SHSTK mismatch for {label}"
        );
        assert_eq!(
            x86_report.get("IBT").unwrap(),
            "Marked",
            "x86 IBT mismatch for {label}"
        );
    }
}

#[test]
fn malformed_gnu_property_notes_do_not_hang_or_report_disabled() {
    // 1. Truncated PT_NOTE (4 bytes < 12-byte Nhdr) previously caused an infinite loop in goblin.
    let truncated_note = write_elf64_with_gnu_property_layout(
        "truncated-pt-note.bin",
        62,
        &[1, 2, 3, 4],
        GnuPropertyLayout::OnlyPtNote,
    );
    let truncated_report = check_report(&truncated_note);
    assert_eq!(truncated_report.get("SHSTK").unwrap(), "Invalid");
    assert_eq!(truncated_report.get("IBT").unwrap(), "Invalid");

    // 2. Out-of-bounds PT_GNU_PROPERTY segment.
    let mut oob = std::fs::read(&truncated_note).unwrap();
    oob[0x40..0x44].copy_from_slice(&0x6474_e553u32.to_le_bytes()); // PT_GNU_PROPERTY
    oob[0x60..0x68].copy_from_slice(&0x4000u64.to_le_bytes()); // p_filesz past EOF
    let oob_path = write_fixture_file("oob-pt-gnu-property.bin", &oob);
    let oob_report = check_report(&oob_path);
    assert_eq!(oob_report.get("SHSTK").unwrap(), "Invalid");
    assert_eq!(oob_report.get("IBT").unwrap(), "Invalid");

    // 3. Invalid alignment (p_align = 16) in PT_GNU_PROPERTY.
    let mut bad_align = std::fs::read(&truncated_note).unwrap();
    bad_align[0x40..0x44].copy_from_slice(&0x6474_e553u32.to_le_bytes());
    bad_align[0x70..0x78].copy_from_slice(&16u64.to_le_bytes()); // invalid p_align
    let bad_align_path = write_fixture_file("bad-align-pt-gnu-property.bin", &bad_align);
    let bad_align_report = check_report(&bad_align_path);
    assert_eq!(bad_align_report.get("SHSTK").unwrap(), "Invalid");
    assert_eq!(bad_align_report.get("IBT").unwrap(), "Invalid");

    // 4. Wrong pr_datasz (2 bytes instead of required 4 bytes) for AArch64 FEATURE_1_AND.
    let bad_datasz_note = build_gnu_property_note(0xc000_0000, &[3, 0]);
    let bad_datasz_path = write_elf64_with_gnu_property_layout(
        "bad-datasz-aarch64.bin",
        183,
        &bad_datasz_note,
        GnuPropertyLayout::OnlyPtGnuProperty,
    );
    let bad_datasz_report = check_report(&bad_datasz_path);
    assert_eq!(bad_datasz_report.get("PAC").unwrap(), "Invalid");
    assert_eq!(bad_datasz_report.get("BTI").unwrap(), "Invalid");
}

#[test]
fn feature_marker_states_are_consistent_between_terminal_and_json() {
    // 1. AArch64 with BTI=1, PAC=0 -> Marked vs Cleared; SHSTK/IBT -> N/A
    let bti_only_note = build_gnu_property_note(0xc000_0000, &1u32.to_le_bytes());
    let bti_only = write_elf64_with_gnu_property_layout(
        "aarch64-bti-only.bin",
        183,
        &bti_only_note,
        GnuPropertyLayout::OnlyPtGnuProperty,
    );
    let bti_report = check_report(&bti_only);
    assert_eq!(bti_report.get("BTI").unwrap(), "Marked");
    assert_eq!(bti_report.get("PAC").unwrap(), "Cleared");
    assert_eq!(bti_report.get("SHSTK").unwrap(), "N/A");
    assert_eq!(bti_report.get("IBT").unwrap(), "N/A");
    let bti_json = run_check_with_args(&bti_only, &["--json"]);
    assert!(bti_json.contains("\"bti\": \"marked\""));
    assert!(bti_json.contains("\"pac\": \"cleared\""));
    assert!(bti_json.contains("\"shstk\": \"not_applicable\""));
    assert!(bti_json.contains("\"ibt\": \"not_applicable\""));

    // 2. AArch64 with no GNU property -> Not Declared
    let undeclared = write_minimal_elf("aarch64-no-prop.bin", 2, 1, 183, 2);
    let undeclared_report = check_report(&undeclared);
    assert_eq!(undeclared_report.get("PAC").unwrap(), "Not Declared");
    assert_eq!(undeclared_report.get("BTI").unwrap(), "Not Declared");
    let undeclared_json = run_check_with_args(&undeclared, &["--json"]);
    assert!(undeclared_json.contains("\"pac\": \"not_declared\""));
    assert!(undeclared_json.contains("\"bti\": \"not_declared\""));

    // 3. Corrupted GNU property -> Invalid (terminal & JSON match)
    let malformed = write_elf64_with_gnu_property_layout(
        "aarch64-malformed-prop.bin",
        183,
        &[1, 2, 3, 4],
        GnuPropertyLayout::OnlyPtGnuProperty,
    );
    let malformed_report = check_report(&malformed);
    assert_eq!(malformed_report.get("PAC").unwrap(), "Invalid");
    assert_eq!(malformed_report.get("BTI").unwrap(), "Invalid");
    let malformed_json = run_check_with_args(&malformed, &["--json"]);
    assert!(malformed_json.contains("\"pac\": \"invalid\""));
    assert!(malformed_json.contains("\"bti\": \"invalid\""));

    // 4. Two distinct GNU property notes in one segment intersect via bitwise AND (3 & 1 = 1)
    let mut combined_notes = build_gnu_property_note(0xc000_0000, &3u32.to_le_bytes());
    combined_notes.extend_from_slice(&build_gnu_property_note(0xc000_0000, &1u32.to_le_bytes()));
    let intersected = write_elf64_with_gnu_property_layout(
        "aarch64-intersected-prop.bin",
        183,
        &combined_notes,
        GnuPropertyLayout::OnlyPtGnuProperty,
    );
    let intersected_report = check_report(&intersected);
    assert_eq!(intersected_report.get("BTI").unwrap(), "Marked");
    assert_eq!(intersected_report.get("PAC").unwrap(), "Cleared");
}

#[test]
fn recursive_batch_scan_continues_past_corrupted_elf_and_reports_valid_entries() {
    let scan_root = repo_root()
        .join("target")
        .join("check-fixtures")
        .join(format!("resilient-scan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scan_root);
    std::fs::create_dir_all(&scan_root).unwrap();

    let valid_bin = build_fixture("resilient-valid", &["-O2", "-fPIE", "-pie"]);
    std::fs::copy(&valid_bin, scan_root.join("good_elf")).unwrap();
    // Truncated file with valid ELF magic so has_elf_magic() selects it and analyze() fails.
    std::fs::write(
        scan_root.join("broken_elf"),
        [0x7f, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00],
    )
    .unwrap();
    std::fs::write(scan_root.join("notes.txt"), b"plain text").unwrap();

    let syscage = env!("CARGO_BIN_EXE_syscage");
    let output = Command::new(syscage)
        .args(["check", "-r", "--json"])
        .arg(&scan_root)
        .output()
        .unwrap();

    let _ = std::fs::remove_dir_all(&scan_root);

    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stdout.trim_start().starts_with('['));
    assert!(stdout.trim_end().ends_with(']'));
    assert!(stdout.contains("good_elf"));
    assert!(!stdout.contains("broken_elf"));
    assert!(stderr.contains("broken_elf"));
}

#[test]
fn fifo_named_pipe_is_rejected_without_blocking() {
    let output_dir = repo_root().join("target").join("check-fixtures");
    std::fs::create_dir_all(&output_dir).unwrap();
    let fifo_path = output_dir.join(format!("nonblocking-{}.fifo", std::process::id()));
    let _ = std::fs::remove_file(&fifo_path);

    let status = Command::new("mkfifo").arg(&fifo_path).status().unwrap();
    assert!(status.success(), "failed to create test FIFO");

    let stderr = run_check_failure(&fifo_path);
    let _ = std::fs::remove_file(&fifo_path);
    assert!(stderr.contains("is not a regular file"));
}

#[test]
fn static_pie_binary_reports_canary_and_fortify_accurately() {
    let output_dir = repo_root().join("target").join("check-fixtures");
    std::fs::create_dir_all(&output_dir).unwrap();
    let binary = output_dir.join("static-pie-hardened");
    let source = repo_root()
        .join("tests")
        .join("fixtures")
        .join("check_probe.c");

    let status = Command::new("cc")
        .arg(&source)
        .args([
            "-O2",
            "-D_FORTIFY_SOURCE=2",
            "-fstack-protector-all",
            "-static-pie",
        ])
        .arg("-o")
        .arg(&binary)
        .status()
        .unwrap();
    if !status.success() {
        return;
    }

    let report = check_report(&binary);
    assert_eq!(report.get("PIE").unwrap(), "Enabled");
    assert_eq!(report.get("Canary").unwrap(), "Enabled");
    assert_eq!(report.get("FORTIFY").unwrap(), "Enabled");

    let stripped = output_dir.join("static-pie-stripped");
    std::fs::copy(&binary, &stripped).unwrap();
    let strip_status = Command::new("strip").arg(&stripped).status().unwrap();
    assert!(strip_status.success(), "failed to strip static-pie fixture");

    let stripped_report = check_report(&stripped);
    assert_eq!(stripped_report.get("PIE").unwrap(), "Enabled");
    assert_eq!(stripped_report.get("Stripped").unwrap(), "Enabled");
    assert_eq!(stripped_report.get("Canary").unwrap(), "Unknown");
    assert_eq!(stripped_report.get("FORTIFY").unwrap(), "Unknown");
}

#[test]
fn compact_check_hides_unrelated_features_but_json_and_verbose_keep_them() {
    let file = write_minimal_elf("compact-arm64", 2, 1, 183, 2);
    let text = run_check_with_args(&file, &[]);
    assert!(text.contains("Hardening") && text.contains("Features") && text.contains("Risk"));
    assert!(text.contains("? PAC") && text.contains("? BTI"));
    assert!(!text.contains("SHSTK") && !text.contains("IBT"));
    assert!(run_check_with_args(&file, &["-v"]).contains("SHSTK:"));
    let data: serde_json::Value =
        serde_json::from_str(&run_check_with_args(&file, &["-jv"])).unwrap();
    assert_eq!(data["arch"]["machine"], "aarch64");
    assert_eq!(data["features"]["shstk"], "not_applicable");
    assert_eq!(data["features"]["pac"], "not_declared");
    assert_eq!(data["risk"]["rwx"], false);
    assert!(data["stripped"].is_boolean());
}

#[test]
fn recursive_scan_reports_unreadable_files_but_ignores_short_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = repo_root()
        .join("target/check-fixtures")
        .join(format!("permissions-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let unreadable = dir.join("unreadable");
    std::fs::copy("/bin/true", &unreadable).unwrap();
    std::fs::write(dir.join("short"), b"abc").unwrap();
    std::fs::copy("/bin/true", dir.join("valid")).unwrap();
    std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
    let can_read = std::fs::File::open(&unreadable).is_ok();
    let output = Command::new(env!("CARGO_BIN_EXE_syscage"))
        .args(["check", "-rj"])
        .arg(&dir)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let reports: Vec<serde_json::Value> = serde_json::from_slice(&output.stdout).unwrap();
    if can_read {
        assert!(output.status.success());
        assert_eq!(reports.len(), 2);
    } else {
        assert_eq!(output.status.code(), Some(1));
        assert_eq!(reports.len(), 1);
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(errors.contains("unreadable") && !errors.contains("short"));
    }
}

#[test]
fn check_returns_an_io_error_if_stdout_is_full() {
    let output = Command::new(env!("CARGO_BIN_EXE_syscage"))
        .args(["check", "/bin/true"])
        .stdout(
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("os error 28"));
}
