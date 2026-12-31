use super::Format;
use super::color::{GREEN, RED, RESET, YELLOW};
use crate::elf::Reports;
use crate::elf::model::{ElfReport, FeatureMarkerStatus, PieStatus, RelroStatus, Status};
use std::fmt::Write as _;
use std::io::Write as _;

pub(crate) fn render(reports: &Reports, format: Format) -> anyhow::Result<()> {
    let Format::Text { use_color, verbose } = format else {
        return super::print_json(reports);
    };
    let rows = match reports {
        Reports::Single(report) => std::slice::from_ref(report),
        Reports::Batch(batch) => batch.as_slice(),
    };
    let width = super::width();
    let mut out = std::io::stdout().lock();
    for (idx, report) in rows.iter().enumerate() {
        if idx > 0 {
            writeln!(out)?;
        }
        out.write_all(format_report(report, use_color, verbose, width).as_bytes())?;
    }
    Ok(())
}

fn format_report(report: &ElfReport, use_color: bool, verbose: bool, width: usize) -> String {
    let mut out = String::new();
    writeln!(out, "  {}", report.path.display()).unwrap();
    let stripped = match report.stripped {
        Status::Enabled => "Stripped",
        Status::Disabled => "Not stripped",
        Status::Unknown => "Stripping unknown",
    };
    if !verbose {
        out.push_str(&super::summary_line(
            &[
                report.arch.machine,
                &format!("{}-bit", report.arch.bits),
                &format!("{} endian", report.arch.endian),
                stripped,
            ],
            width,
        ));
    } else {
        writeln!(out, "\n{}", super::heading("Binary", use_color, width)).unwrap();
        writeln!(out, "    {:<14} {}", "Arch:", report.arch).unwrap();
        writeln!(out, "    {:<14} {}", "Stripped:", report.stripped.as_str()).unwrap();
    }
    let field = |name: &str, value: &str, color: &str| {
        let mark = match color {
            GREEN => "✓",
            RED => "✗",
            YELLOW => "?",
            _ => "·",
        };
        let label = format!("{name}:");
        let value = if use_color && !color.is_empty() {
            format!("{color}{value}{RESET}")
        } else {
            value.to_owned()
        };
        if verbose {
            format!("{label:<14} {value}")
        } else {
            format!("{mark} {name:<9} {value}")
        }
    };
    let mut section = |name: &str, cells: Vec<String>| {
        if cells.is_empty() {
            return;
        }
        writeln!(out, "\n{}", super::heading(name, use_color, width)).unwrap();
        let columns = if verbose || width < 62 { 1 } else { 2 };
        for row in cells.chunks(columns) {
            write!(out, "    {}", row[0]).unwrap();
            if let [left, right] = row {
                let used = super::color::strip_ansi(left).chars().count();
                if left.contains('\n')
                    || right.contains('\n')
                    || used > 30
                    || 36 + super::color::strip_ansi(right).chars().count() > width
                {
                    out.push_str("\n    ");
                } else {
                    out.push_str(&" ".repeat(32 - used));
                }
                out.push_str(right);
            }
            out.push('\n');
        }
    };
    let flag = |name, status: &Status, risk: bool| {
        let color = match status {
            Status::Unknown => YELLOW,
            Status::Enabled if !risk => GREEN,
            Status::Disabled if risk => GREEN,
            _ => RED,
        };
        field(name, status.as_str(), color)
    };
    let (pie, color) = match report.pie {
        PieStatus::Enabled => ("Enabled".to_string(), GREEN),
        PieStatus::Dso => ("DSO".to_string(), GREEN),
        PieStatus::Unknown => ("Unknown".to_string(), YELLOW),
        PieStatus::Disabled => (
            report
                .pie_base
                .map(|a| {
                    let base = format!("(base {a:#x})");
                    let indent = if verbose { 19 } else { 16 };
                    if indent + 9 + base.len() > width {
                        format!("Disabled\n      {base}")
                    } else {
                        format!("Disabled {base}")
                    }
                })
                .unwrap_or_else(|| "Disabled".to_string()),
            RED,
        ),
    };
    section(
        "Hardening",
        vec![
            field(
                "RELRO",
                report.relro.as_str(),
                match report.relro {
                    RelroStatus::Full => GREEN,
                    RelroStatus::Partial => YELLOW,
                    RelroStatus::None => RED,
                },
            ),
            flag("Canary", &report.canary, false),
            flag("NX", &report.nx, false),
            field("PIE", &pie, color),
            flag("FORTIFY", &report.fortify, false),
        ],
    );
    let mut features = Vec::new();
    for (name, status) in [
        ("SHSTK", report.shstk),
        ("IBT", report.ibt),
        ("PAC", report.pac),
        ("BTI", report.bti),
    ] {
        use FeatureMarkerStatus::*;
        let color = match status {
            NotApplicable if !verbose => continue,
            NotApplicable => "",
            Marked => GREEN,
            Cleared => RED,
            NotDeclared | Invalid => YELLOW,
        };
        features.push(field(name, status.as_str(), color));
    }
    section("Features", features);
    section(
        "Risk",
        vec![
            flag("RPATH", &report.rpath, true),
            flag("RUNPATH", &report.runpath, true),
            flag("RWX", &report.rwx, true),
        ],
    );
    out
}
#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::format_report;
    use crate::elf::model::{ElfReport, FeatureMarkerStatus, PieStatus, RelroStatus, Status};
    use crate::strip_ansi;

    #[test]
    fn format_report_prints_expected_fields() {
        let report = ElfReport {
            path: PathBuf::from("/tmp/demo"),
            arch: crate::elf::model::Architecture {
                machine: "x86_64",
                bits: 64,
                endian: "little",
            },
            relro: RelroStatus::Full,
            shstk: FeatureMarkerStatus::Marked,
            ibt: FeatureMarkerStatus::Cleared,
            pac: FeatureMarkerStatus::NotApplicable,
            bti: FeatureMarkerStatus::Invalid,
            canary: Status::Enabled,
            nx: Status::Enabled,
            pie: PieStatus::Enabled,
            fortify: Status::Disabled,
            rpath: Status::Disabled,
            runpath: Status::Disabled,
            stripped: Status::Disabled,
            rwx: Status::Disabled,
            pie_base: Some(0x400000),
        };

        let output = format_report(&report, true, true, 68);
        let plain = strip_ansi(&output);
        assert!(output.contains("\x1b[32mFull RELRO\x1b[0m"));
        assert!(output.contains("SHSTK:         \x1b[32mMarked\x1b[0m"));
        assert!(output.contains("IBT:           \x1b[31mCleared\x1b[0m"));
        assert!(output.contains("PAC:           N/A\n"));
        assert!(output.contains("BTI:           \x1b[33mInvalid\x1b[0m"));
        assert!(plain.contains("  /tmp/demo"));
        assert!(plain.contains("amd64-64-little"));
        assert!(plain.contains("Full RELRO"));

        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(json.contains("\"shstk\": \"marked\""));
        assert!(json.contains("\"ibt\": \"cleared\""));
        assert!(json.contains("\"pac\": \"not_applicable\""));
        assert!(json.contains("\"bti\": \"invalid\""));

        let no_color = format_report(&report, false, true, 68);
        assert!(!no_color.contains('\x1b'));
        assert_eq!(no_color, plain);
    }

    #[test]
    fn disabled_pie_includes_base_address() {
        let report = ElfReport {
            path: PathBuf::from("/tmp/demo"),
            arch: crate::elf::model::Architecture {
                machine: "x86_64",
                bits: 64,
                endian: "little",
            },
            relro: RelroStatus::None,
            shstk: FeatureMarkerStatus::NotDeclared,
            ibt: FeatureMarkerStatus::NotDeclared,
            pac: FeatureMarkerStatus::NotApplicable,
            bti: FeatureMarkerStatus::NotApplicable,
            canary: Status::Disabled,
            nx: Status::Disabled,
            pie: PieStatus::Disabled,
            fortify: Status::Disabled,
            rpath: Status::Disabled,
            runpath: Status::Disabled,
            stripped: Status::Disabled,
            rwx: Status::Disabled,
            pie_base: Some(0x400000),
        };

        let colored = format_report(&report, true, true, 68);
        assert!(colored.contains("SHSTK:         \x1b[33mNot Declared\x1b[0m"));
        let plain = strip_ansi(&colored);
        assert!(plain.contains("PIE:           Disabled (base 0x400000)"));
        let narrow = format_report(&report, false, false, 32);
        assert!(narrow.contains("(base 0x400000)"));
        assert!(narrow.lines().all(|line| line.chars().count() <= 32));
        assert_eq!(strip_ansi(&format_report(&report, true, false, 32)), narrow);

        let json = serde_json::to_string_pretty(&report).unwrap();
        assert!(json.contains("\"shstk\": \"not_declared\""));
        assert!(json.contains("\"pie\": \"disabled\""));
        assert!(json.contains("\"pie_base\": \"0x400000\""));
    }

    #[test]
    fn risk_fields_use_inverted_colors_and_stripped_is_neutral() {
        let risky = ElfReport {
            path: PathBuf::from("/tmp/risky\"quoted\\path"),
            arch: crate::elf::model::Architecture {
                machine: "x86_64",
                bits: 64,
                endian: "little",
            },
            relro: RelroStatus::Full,
            shstk: FeatureMarkerStatus::Marked,
            ibt: FeatureMarkerStatus::Marked,
            pac: FeatureMarkerStatus::Marked,
            bti: FeatureMarkerStatus::Marked,
            canary: Status::Enabled,
            nx: Status::Enabled,
            pie: PieStatus::Dso,
            fortify: Status::Enabled,
            rpath: Status::Enabled,
            runpath: Status::Enabled,
            stripped: Status::Enabled,
            rwx: Status::Enabled,
            pie_base: None,
        };
        let risky_out = format_report(&risky, true, true, 68);
        assert!(risky_out.contains("PIE:           \x1b[32mDSO\x1b[0m"));
        assert!(risky_out.contains("RPATH:         \x1b[31mEnabled\x1b[0m"));
        assert!(risky_out.contains("RUNPATH:       \x1b[31mEnabled\x1b[0m"));
        assert!(risky_out.contains("RWX:           \x1b[31mEnabled\x1b[0m"));
        assert!(risky_out.contains("Stripped:      Enabled\n"));

        let json = serde_json::to_string_pretty(&risky).unwrap();
        assert!(json.contains("\"file\": \"/tmp/risky\\\"quoted\\\\path\""));
        assert!(json.contains("\"pie\": \"dso\""));
        assert!(json.contains("\"pie_base\": null"));

        let safe = ElfReport {
            rpath: Status::Disabled,
            runpath: Status::Disabled,
            stripped: Status::Disabled,
            rwx: Status::Disabled,
            ..risky
        };
        let safe_out = format_report(&safe, true, true, 68);
        assert!(safe_out.contains("RPATH:         \x1b[32mDisabled\x1b[0m"));
        assert!(safe_out.contains("RUNPATH:       \x1b[32mDisabled\x1b[0m"));
        assert!(safe_out.contains("RWX:           \x1b[32mDisabled\x1b[0m"));
        assert!(safe_out.contains("Stripped:      Disabled\n"));
    }
}
