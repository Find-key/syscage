use std::fmt::Write as _;

use super::model::{ChecksecReport, PieStatus, RelroStatus, Status};

const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RESET: &str = "\x1b[0m";

pub(crate) fn format_report(report: &ChecksecReport, use_color: bool) -> String {
    let mut output = String::new();

    writeln!(&mut output, "File: {}", report.path.display()).unwrap();
    writeln!(&mut output, "{:<14} {}", "Arch:", report.arch).unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "RELRO:",
        colorize_relro(&report.relro, use_color)
    )
    .unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "SHSTK:",
        colorize_hardening(&report.shstk, use_color)
    )
    .unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "IBT:",
        colorize_hardening(&report.ibt, use_color)
    )
    .unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "Canary:",
        colorize_hardening(&report.canary, use_color)
    )
    .unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "NX:",
        colorize_hardening(&report.nx, use_color)
    )
    .unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "PIE:",
        colorize_pie(report, use_color)
    )
    .unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "FORTIFY:",
        colorize_hardening(&report.fortify, use_color)
    )
    .unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "RPATH:",
        colorize_risk(&report.rpath, use_color)
    )
    .unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "RUNPATH:",
        colorize_risk(&report.runpath, use_color)
    )
    .unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "Stripped:",
        colorize_info(&report.stripped, use_color)
    )
    .unwrap();
    writeln!(
        &mut output,
        "{:<14} {}",
        "RWX:",
        colorize_risk(&report.rwx, use_color)
    )
    .unwrap();

    output
}

fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                write!(&mut out, "\\u{:04x}", c as u32).unwrap();
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(crate) fn format_report_json(report: &ChecksecReport) -> String {
    let pie_label = match report.pie {
        PieStatus::Enabled => "Enabled",
        PieStatus::Dso => "DSO",
        PieStatus::Disabled => "Disabled",
        PieStatus::Unknown => "Unknown",
    };
    let pie_base = match report.pie_base {
        Some(addr) => json_escape(&format!("{addr:#x}")),
        None => "null".to_string(),
    };

    format!(
        "{{\n  \"file\": {},\n  \"arch\": {},\n  \"relro\": {},\n  \"shstk\": {},\n  \"ibt\": {},\n  \"canary\": {},\n  \"nx\": {},\n  \"pie\": {},\n  \"pie_base\": {},\n  \"fortify\": {},\n  \"rpath\": {},\n  \"runpath\": {},\n  \"stripped\": {},\n  \"rwx\": {}\n}}",
        json_escape(&report.path.to_string_lossy()),
        json_escape(&report.arch),
        json_escape(report.relro.as_str()),
        json_escape(report.shstk.as_str()),
        json_escape(report.ibt.as_str()),
        json_escape(report.canary.as_str()),
        json_escape(report.nx.as_str()),
        json_escape(pie_label),
        pie_base,
        json_escape(report.fortify.as_str()),
        json_escape(report.rpath.as_str()),
        json_escape(report.runpath.as_str()),
        json_escape(report.stripped.as_str()),
        json_escape(report.rwx.as_str()),
    )
}

fn colorize(text: String, color: &str, use_color: bool) -> String {
    if use_color {
        format!("{color}{text}{RESET}")
    } else {
        text
    }
}

fn colorize_hardening(status: &Status, use_color: bool) -> String {
    match status {
        Status::Enabled => colorize(status.as_str().to_string(), GREEN, use_color),
        Status::Disabled => colorize(status.as_str().to_string(), RED, use_color),
        Status::Unknown => colorize(status.as_str().to_string(), YELLOW, use_color),
    }
}

fn colorize_risk(status: &Status, use_color: bool) -> String {
    match status {
        Status::Enabled => colorize(status.as_str().to_string(), RED, use_color),
        Status::Disabled => colorize(status.as_str().to_string(), GREEN, use_color),
        Status::Unknown => colorize(status.as_str().to_string(), YELLOW, use_color),
    }
}

fn colorize_info(status: &Status, use_color: bool) -> String {
    match status {
        Status::Unknown => colorize(status.as_str().to_string(), YELLOW, use_color),
        Status::Enabled | Status::Disabled => status.as_str().to_string(),
    }
}

fn colorize_relro(relro: &RelroStatus, use_color: bool) -> String {
    match relro {
        RelroStatus::Full => colorize(relro.as_str().to_string(), GREEN, use_color),
        RelroStatus::None => colorize(relro.as_str().to_string(), RED, use_color),
        RelroStatus::Partial => colorize(relro.as_str().to_string(), YELLOW, use_color),
    }
}

fn colorize_pie(report: &ChecksecReport, use_color: bool) -> String {
    match report.pie {
        PieStatus::Disabled => {
            let base = report
                .pie_base
                .map(|addr| format!("Disabled (base {addr:#x})"))
                .unwrap_or_else(|| "Disabled".to_string());
            colorize(base, RED, use_color)
        }
        PieStatus::Enabled => colorize("Enabled".to_string(), GREEN, use_color),
        PieStatus::Dso => colorize("DSO".to_string(), GREEN, use_color),
        PieStatus::Unknown => colorize("Unknown".to_string(), YELLOW, use_color),
    }
}

#[cfg(test)]
pub(crate) fn strip_ansi(text: &str) -> String {
    let mut result = String::new();
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' && matches!(chars.peek(), Some('[')) {
            chars.next();
            for next in chars.by_ref() {
                if next == 'm' {
                    break;
                }
            }
            continue;
        }
        result.push(ch);
    }

    result
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{format_report, format_report_json, strip_ansi};
    use crate::checksec::model::{ChecksecReport, PieStatus, RelroStatus, Status};

    #[test]
    fn format_report_prints_expected_fields() {
        let report = ChecksecReport {
            path: PathBuf::from("/tmp/demo"),
            arch: "amd64-64-little".to_string(),
            relro: RelroStatus::Full,
            shstk: Status::Enabled,
            ibt: Status::Enabled,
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

        let output = format_report(&report, true);
        let plain = strip_ansi(&output);
        assert!(output.contains("\x1b[32mFull RELRO\x1b[0m"));
        assert!(plain.contains("File: /tmp/demo"));
        assert!(plain.contains("amd64-64-little"));
        assert!(plain.contains("Full RELRO"));
        assert!(plain.contains("SHSTK:"));
        assert!(plain.contains("IBT:"));

        let no_color = format_report(&report, false);
        assert!(!no_color.contains('\x1b'));
        assert_eq!(no_color, plain);
    }

    #[test]
    fn disabled_pie_includes_base_address() {
        let report = ChecksecReport {
            path: PathBuf::from("/tmp/demo"),
            arch: "amd64-64-little".to_string(),
            relro: RelroStatus::None,
            shstk: Status::Disabled,
            ibt: Status::Disabled,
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

        let plain = strip_ansi(&format_report(&report, true));
        assert!(plain.contains("PIE:           Disabled (base 0x400000)"));

        let json = format_report_json(&report);
        assert!(json.contains("\"pie\": \"Disabled\""));
        assert!(json.contains("\"pie_base\": \"0x400000\""));
    }

    #[test]
    fn risk_fields_use_inverted_colors_and_stripped_is_neutral() {
        let risky = ChecksecReport {
            path: PathBuf::from("/tmp/risky\"quoted\\path"),
            arch: "amd64-64-little".to_string(),
            relro: RelroStatus::Full,
            shstk: Status::Enabled,
            ibt: Status::Enabled,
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
        let risky_out = format_report(&risky, true);
        assert!(risky_out.contains("PIE:           \x1b[32mDSO\x1b[0m"));
        assert!(risky_out.contains("RPATH:         \x1b[31mEnabled\x1b[0m"));
        assert!(risky_out.contains("RUNPATH:       \x1b[31mEnabled\x1b[0m"));
        assert!(risky_out.contains("RWX:           \x1b[31mEnabled\x1b[0m"));
        assert!(risky_out.contains("Stripped:      Enabled\n"));

        let json = format_report_json(&risky);
        assert!(json.contains("\"file\": \"/tmp/risky\\\"quoted\\\\path\""));
        assert!(json.contains("\"pie\": \"DSO\""));
        assert!(json.contains("\"pie_base\": null"));

        let safe = ChecksecReport {
            rpath: Status::Disabled,
            runpath: Status::Disabled,
            stripped: Status::Disabled,
            rwx: Status::Disabled,
            ..risky
        };
        let safe_out = format_report(&safe, true);
        assert!(safe_out.contains("RPATH:         \x1b[32mDisabled\x1b[0m"));
        assert!(safe_out.contains("RUNPATH:       \x1b[32mDisabled\x1b[0m"));
        assert!(safe_out.contains("RWX:           \x1b[32mDisabled\x1b[0m"));
        assert!(safe_out.contains("Stripped:      Disabled\n"));
    }
}
