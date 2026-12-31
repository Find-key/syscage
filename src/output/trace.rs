use super::Format;
use super::color::{BOLD_CYAN, GREEN, RED, RESET, YELLOW};
use crate::seccomp::{
    analysis::{Analysis, summarize},
    bpf::{BPF_RET_K, SockFilter},
    describe_arch_const, describe_condition,
    model::{DecodedRule, InstallSource, Installation},
};
use crate::tracer::{TraceEvent, TraceSummary};
use std::fmt::Write as _;
use std::io::{self, Write as _};

#[derive(serde::Serialize)]
struct CapturedEvent {
    pid: i32,
    arch: Option<String>,
    source: &'static str,
    source_detail: String,
    instruction_count: usize,
    analysis: Option<Analysis>,
    mode: &'static str,
    status: &'static str,
    status_detail: String,
    errno: Option<i32>,
    failed_tid: Option<i64>,
    listener_fd: Option<i64>,
    rules: Vec<DecodedRule>,
}

#[derive(serde::Serialize)]
struct TraceReport<'a> {
    binary: &'a str,
    args: &'a [String],
    pid: i32,
    stopped_after_filter: bool,
    timed_out: bool,
    filters: &'a [CapturedEvent],
}

impl From<Installation> for CapturedEvent {
    fn from(event: Installation) -> Self {
        Self {
            pid: event.pid,
            arch: event.arch.map(|arch| {
                describe_arch_const(arch)
                    .trim_start_matches("ARCH_")
                    .to_ascii_lowercase()
            }),
            source: match event.source {
                InstallSource::PrctlStrict | InstallSource::PrctlFilter => "prctl",
                _ => "seccomp",
            },
            source_detail: event.source.describe(),
            instruction_count: event.rules.as_ref().map_or(0, Vec::len),
            analysis: if event.status.is_loaded() {
                event
                    .arch
                    .zip(event.rules.as_deref())
                    .map(|(arch, rules)| summarize(rules, arch))
            } else {
                None
            },
            mode: if event.source.is_strict() {
                "strict"
            } else {
                "filter"
            },
            status: if event.status.is_loaded() {
                "loaded"
            } else {
                "failed"
            },
            status_detail: event.status.describe(),
            errno: event.status.errno(),
            failed_tid: event.status.failed_tid(),
            listener_fd: event.status.listener_fd(),
            rules: event.rules.unwrap_or_default(),
        }
    }
}

pub(crate) struct TraceOutput {
    format: Format,
    compact: bool,
    index: usize,
    keep_running: bool,
    root_pid: Option<i32>,
    events: Vec<CapturedEvent>,
}

impl TraceOutput {
    pub fn new(
        binary: &str,
        args: &[String],
        format: Format,
        compact: bool,
        keep_running: bool,
    ) -> io::Result<Self> {
        if let Format::Text { verbose, .. } = format {
            if !compact {
                writeln!(io::stdout(), "  {binary}")?;
            }
            if verbose && !args.is_empty() {
                writeln!(io::stdout(), "  Args: {args:?}")?;
            }
        }

        Ok(Self {
            format,
            compact,
            index: 0,
            keep_running,
            root_pid: None,
            events: Vec::new(),
        })
    }

    pub fn emit(&mut self, event: TraceEvent) -> io::Result<()> {
        let Format::Text { use_color, verbose } = self.format else {
            if let TraceEvent::Installation(install) = event {
                self.events.push(install.into());
            }
            return Ok(());
        };
        match event {
            TraceEvent::Started(pid) => {
                self.root_pid = Some(pid);
                if verbose {
                    writeln!(io::stdout(), "  PID {pid}")?;
                }
            }
            TraceEvent::Installation(install) => {
                self.index += 1;
                if self.compact && (self.keep_running || self.index > 1) {
                    writeln!(io::stdout(), "  Filter {}", self.index)?;
                }
                print_seccomp_program(
                    install,
                    self.root_pid,
                    use_color,
                    verbose,
                    self.compact,
                    (verbose || self.keep_running || self.index > 1).then_some(self.index),
                )?;
            }
            TraceEvent::Exited(status) => {
                if verbose || status != 0 {
                    writeln!(io::stdout(), "Child exit with {status}")?;
                }
            }
            TraceEvent::Signaled(signal) => writeln!(io::stdout(), "Child killed by {signal:?}")?,
            TraceEvent::Stopping => {
                if verbose {
                    writeln!(
                        io::stdout(),
                        "\n  Stopping tracee after filter installation"
                    )?;
                }
            }
        }
        Ok(())
    }

    pub fn finish(
        self,
        binary: &str,
        args: &[String],
        summary: &TraceSummary,
    ) -> anyhow::Result<()> {
        if self.index == 0
            && !summary.timed_out
            && summary.errors.is_empty()
            && matches!(self.format, Format::Text { .. })
        {
            writeln!(io::stdout(), "  No seccomp installation observed")?;
        }
        if let Format::Json = self.format {
            super::print_json(&TraceReport {
                binary,
                args,
                pid: summary.root_pid,
                stopped_after_filter: summary.stopped_after_filter,
                timed_out: summary.timed_out,
                filters: &self.events,
            })?;
        }
        Ok(())
    }
}

fn action_style(kind: &str, color: bool) -> String {
    let label = kind.to_ascii_uppercase();
    if !color {
        return label;
    }
    let tint = match kind {
        "allow" => GREEN,
        "kill_process" | "kill_thread" => RED,
        "conditional" => "\x1b[34m",
        "trace" | "user_notif" => "\x1b[35m",
        "log" => BOLD_CYAN,
        _ => YELLOW,
    };
    format!("{tint}{label}{RESET}")
}

fn errno_label(n: u32, verbose: bool) -> String {
    use nix::errno::Errno;
    match Errno::from_raw(n as i32) {
        Errno::UnknownErrno => n.to_string(),
        err if verbose => format!("{err:?} ({n})"),
        err => format!("{err:?}"),
    }
}

fn detail(kind: &str, data: Option<u32>, verbose: bool) -> String {
    match data {
        Some(n) if kind == "errno" => {
            format!(" → {}", errno_label(n, verbose))
        }
        Some(n) => format!(" ({n})"),
        None => String::new(),
    }
}

// Use the uncolored label length for alignment and wrap at syscall boundaries.
fn call_rows(
    analysis: &Analysis,
    compact: bool,
    color: bool,
    width: usize,
    verbose: bool,
) -> String {
    let mut out = String::new();
    let aligned = !compact && width >= 46;
    let total: usize = analysis.groups.values().map(Vec::len).sum();
    if !compact && total > 0 {
        writeln!(
            out,
            "\n{}",
            super::heading(&format!("Explicit syscalls · {total}"), color, width)
        )
        .unwrap();
    }
    for (kind, calls) in &analysis.groups {
        let label = format!("{} ({})", action_style(kind, color), calls.len());
        let label_len = super::color::strip_ansi(&label).len();
        let padding = if aligned {
            19usize.saturating_sub(label_len).max(2)
        } else {
            2
        };
        let margin = if compact { "  " } else { "    " };
        let start = margin.len() + label_len + padding;
        let mut indent = if aligned { start } else { margin.len() + 2 };
        let mut used = start - padding;
        write!(out, "{margin}{label}").unwrap();
        for (i, call) in calls.iter().enumerate() {
            let name = call
                .name
                .map(str::to_owned)
                .unwrap_or_else(|| format!("#{}", call.nr));
            let name = if !compact && call.name.is_some() {
                format!("{name} [#{}]", call.nr)
            } else {
                name
            };
            let item = name + &detail(kind, call.data, verbose);
            let len = item.chars().count();
            let separator = if i == 0 { padding } else { 2 };
            if used + len + separator > width {
                if indent + len > width {
                    indent = margin.len() + 2;
                }
                out.push('\n');
                out.push_str(&" ".repeat(indent));
                used = indent;
            } else {
                if i == 0 {
                    out.push_str(&" ".repeat(padding));
                } else {
                    out.push_str(", ");
                }
                used += separator;
            }
            out.push_str(&item);
            used += len;
        }
        out.push('\n');
    }
    out
}

fn branch_target(rules: &[DecodedRule], pc: usize, skip: u8, verbose: bool) -> String {
    let next = pc + 1 + usize::from(skip);
    match rules.get(next) {
        Some(line) if line.rule.code == BPF_RET_K => {
            if line.rule.k & libc::SECCOMP_RET_ACTION_FULL == libc::SECCOMP_RET_ERRNO {
                let data = line.rule.k & libc::SECCOMP_RET_DATA;
                format!("ERRNO [{}]", errno_label(data, verbose))
            } else {
                line.comment.trim_start_matches("return ").to_string()
            }
        }
        Some(_) => format!("continue at {next:04}"),
        None => "unknown".into(),
    }
}

fn explain_partial(
    analysis: &Analysis,
    rules: &[DecodedRule],
    width: usize,
    color: bool,
    verbose: bool,
) -> String {
    let mut out = format!("\n{}\n", super::heading("Analysis details", color, width));
    const LIMIT: usize = 8;
    let mut shown = 0;
    let mut explained = std::collections::BTreeSet::new();
    for call in analysis.groups.get("conditional").into_iter().flatten() {
        let Some(condition) = &call.condition else {
            continue;
        };
        let pc = condition.pc;
        let Some(line) = rules.get(pc) else { continue };
        let rule = line.rule;
        let name = call
            .name
            .map(str::to_owned)
            .unwrap_or_else(|| format!("#{}", call.nr));
        let test = describe_condition(condition.offset, condition.arch, rule);
        let condition = format!("    {pc:04}  {name} · {test}");
        if condition.chars().count() <= width {
            writeln!(out, "{condition}").unwrap();
        } else {
            writeln!(out, "    {pc:04}  {name}\n      {test}").unwrap();
        }
        let yes = branch_target(rules, pc, rule.jt, verbose);
        let no = branch_target(rules, pc, rule.jf, verbose);
        let branches = format!("          true → {yes}    false → {no}");
        if branches.chars().count() <= width {
            writeln!(out, "{branches}").unwrap();
        } else {
            let pad = if width < 40 { "      " } else { "          " };
            writeln!(out, "{pad}true  → {yes}\n{pad}false → {no}").unwrap();
        }
        explained.insert(pc);
        shown += 1;
        if shown == LIMIT {
            break;
        }
    }
    let remaining = analysis.unresolved.difference(&explained);
    let omitted = (analysis.groups.get("conditional").map_or(0, Vec::len)
        + remaining.clone().count())
    .saturating_sub(LIMIT);
    for pc in remaining.take(LIMIT - shown) {
        let op = rules
            .get(*pc)
            .map_or("unknown instruction", |line| line.comment.as_str());
        if 23 + op.chars().count() <= width {
            writeln!(out, "    {pc:04}  Unresolved · {op}").unwrap();
        } else {
            writeln!(out, "    {pc:04}  Unresolved\n      {op}").unwrap();
        }
    }
    if omitted > 0 {
        writeln!(out, "    … {omitted} more").unwrap();
    }
    out
}

fn policy(
    analysis: &Analysis,
    rules: &[DecodedRule],
    arch: &str,
    compact: bool,
    color: bool,
    width: usize,
    verbose: bool,
) -> String {
    let mut out = String::new();
    let default = analysis.default_action.as_deref().unwrap_or("unknown");
    let action = action_style(default, color) + &detail(default, analysis.default_data, verbose);

    let quality = format!("{:?}", analysis.status);
    let quality = if color && analysis.status != crate::seccomp::analysis::Quality::Complete {
        format!("{YELLOW}{quality}{RESET}")
    } else {
        quality
    };
    if compact {
        let status = if analysis.unresolved.is_empty() {
            ""
        } else {
            &quality
        };
        let default = format!("Default: {action}");
        let summary = super::summary_line(&[arch, &default, status], width);
        if summary.lines().count() > 1 && !status.is_empty() {
            out.push_str(&super::summary_line(&[arch, status], width));
            writeln!(out, "  {default}").unwrap();
        } else {
            out.push_str(&summary);
        }
    } else if width >= 52 && analysis.default_data.is_none() {
        writeln!(out, "    Default: {action}    Analysis: {quality}").unwrap();
    } else {
        writeln!(out, "    Default: {action}\n    Analysis: {quality}").unwrap();
    }
    out.push_str(&call_rows(analysis, compact, color, width, verbose));
    if !analysis.unresolved.is_empty() && !compact {
        out.push_str(&explain_partial(analysis, rules, width, color, verbose));
    } else if !analysis.unresolved.is_empty() {
        let prefix = "  Unresolved at";
        out.push_str(prefix);
        let mut used = prefix.len();
        for (i, pc) in analysis.unresolved.iter().take(8).enumerate() {
            let sep = if i == 0 { " " } else { ", " };
            if used + sep.len() + 4 > width {
                out.push_str("\n  ");
                used = 2;
            } else {
                out.push_str(sep);
                used += sep.len();
            }
            write!(out, "{pc:04}").unwrap();
            used += 4;
        }
        if analysis.unresolved.len() > 8 {
            out.push_str(if used + 2 > width { "\n  …" } else { " …" });
        }
        out.push('\n');
    }
    out
}

fn print_seccomp_program(
    event: Installation,
    root_pid: Option<i32>,
    use_color: bool,
    verbose: bool,
    compact: bool,
    index: Option<usize>,
) -> io::Result<()> {
    let mut out = io::stdout().lock();
    let record = CapturedEvent::from(event);
    let width = super::width();
    let arch = record.arch.as_deref().unwrap_or(record.mode);
    let size = record.instruction_count;
    let unit = if size == 1 {
        "instruction"
    } else {
        "instructions"
    };
    if !compact {
        let mut title =
            index.map_or_else(|| "Seccomp policy".to_string(), |i| format!("Filter {i}"));
        if let Some(arch) = &record.arch {
            write!(title, " · {arch}").unwrap();
        }
        writeln!(out, "\n{}", super::heading(&title, use_color, width))?;
    }
    if Some(record.pid) != root_pid {
        writeln!(out, "    PID: {}", record.pid)?;
    }
    if verbose {
        writeln!(out, "    Status: {}", format_status(&record, use_color))?;
        writeln!(out, "    Source: {}", record.source_detail)?;
        if record.arch.is_some() {
            writeln!(out, "    BPF: {size} {unit}")?;
        }
    } else if record.status == "failed" || record.listener_fd.is_some() {
        writeln!(
            out,
            "    Status: {} · {}",
            format_status(&record, use_color),
            record.source
        )?;
    }
    if record.mode == "strict" && record.status == "loaded" {
        writeln!(
            out,
            "    Mode: strict (only read, write, _exit, sigreturn allowed)"
        )?;
    } else if let Some(analysis) = record.analysis {
        write!(
            out,
            "{}",
            policy(
                &analysis,
                &record.rules,
                arch,
                compact,
                use_color,
                width,
                verbose
            )
        )?;
    } else if verbose && record.status == "failed" {
        writeln!(out, "    Policy not installed")?;
    }
    if verbose && !record.rules.is_empty() {
        writeln!(out, "\n{}", super::heading("Disassembly", use_color, width))?;
        write!(out, "{}", format_program(&record.rules, use_color))?;
    }
    Ok(())
}

fn format_status(record: &CapturedEvent, use_color: bool) -> std::borrow::Cow<'_, str> {
    let text = &record.status_detail;
    if !use_color {
        return text.as_str().into();
    }
    let color = if record.status == "loaded" {
        GREEN
    } else {
        RED
    };
    format!("{color}{text}{RESET}").into()
}

fn colorize_comment(rule: SockFilter, comment: &str, use_color: bool) -> String {
    if !use_color {
        return comment.to_string();
    }
    if rule.code == BPF_RET_K {
        let action = rule.k & libc::SECCOMP_RET_ACTION_FULL;
        let color = match action {
            libc::SECCOMP_RET_ALLOW => Some(GREEN),
            libc::SECCOMP_RET_KILL_PROCESS | libc::SECCOMP_RET_KILL_THREAD => Some(RED),
            libc::SECCOMP_RET_ERRNO
            | libc::SECCOMP_RET_TRAP
            | libc::SECCOMP_RET_TRACE
            | libc::SECCOMP_RET_LOG
            | libc::SECCOMP_RET_USER_NOTIF => Some(YELLOW),
            _ => None,
        };
        if let Some(color) = color {
            return format!("{color}{comment}{RESET}");
        }
    } else if comment.contains("[out of bounds]") {
        return format!("{RED}{comment}{RESET}");
    }
    comment.to_string()
}

fn format_program(decoded: &[DecodedRule], use_color: bool) -> String {
    let mut output = String::new();

    writeln!(&mut output).unwrap();
    writeln!(&mut output, " line  CODE  JT   JF      K           COMMENT").unwrap();
    writeln!(
        &mut output,
        "=============================================================="
    )
    .unwrap();

    if decoded.is_empty() {
        writeln!(&mut output, " <empty>").unwrap();
        return output;
    }

    for item in decoded {
        let rendered_comment = colorize_comment(item.rule, &item.comment, use_color);
        writeln!(
            &mut output,
            " {:04}: 0x{:02x} 0x{:02x} 0x{:02x} 0x{:08x}  {}",
            item.line, item.rule.code, item.rule.jt, item.rule.jf, item.rule.k, rendered_comment
        )
        .unwrap();
    }

    output
}

#[cfg(test)]
mod tests;
