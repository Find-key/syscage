use std::path::{Path, PathBuf};
use std::process::Command;

mod fixtures;

fn build_fixture(name: &str) -> PathBuf {
    build_fixture_with_flags(name, &[])
}

fn build_fixture_with_flags(name: &str, flags: &[&str]) -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    fixtures::compile(&fixtures::source(name), &format!("{name}-{unique}"), flags)
        .unwrap_or_else(|| panic!("failed to build {name}"))
}

fn filters() -> &'static Path {
    static BINARY: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BINARY.get_or_init(|| build_fixture("seccomp_filters"))
}

fn run_syscage_with_flags(binary: &Path, flags: &[&str], extra_args: &[&str]) -> String {
    let syscage = env!("CARGO_BIN_EXE_syscage");
    let mut command = Command::new(syscage);
    command.arg("trace").args(flags).arg(binary);
    if !extra_args.is_empty() {
        command.arg("--");
        command.args(extra_args);
    }

    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "syscage failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn run_syscage(binary: &Path, extra_args: &[&str]) -> String {
    run_syscage_with_flags(binary, &[], extra_args)
}

fn run_syscage_failure(binary: &Path, flags: &[&str], args: &[&str]) -> String {
    let syscage = env!("CARGO_BIN_EXE_syscage");
    let output = Command::new(syscage)
        .arg("trace")
        .args(flags)
        .arg(binary)
        .args(args)
        .output()
        .unwrap();

    assert!(
        !output.status.success(),
        "syscage unexpectedly succeeded:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );

    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn ptrace_is_permitted() -> bool {
    use nix::sys::ptrace;
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    use nix::unistd::{ForkResult, fork};
    use std::sync::OnceLock;

    static PERMITTED: OnceLock<bool> = OnceLock::new();
    *PERMITTED.get_or_init(|| {
        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return false;
        }
        match unsafe { fork() } {
            Ok(ForkResult::Child) => unsafe {
                libc::close(fds[1]);
                let mut b = 0u8;
                let _ = libc::read(fds[0], (&mut b as *mut u8).cast(), 1);
                libc::close(fds[0]);
                libc::_exit(0);
            },
            Ok(ForkResult::Parent { child }) => {
                unsafe {
                    libc::close(fds[0]);
                }
                let seized = ptrace::seize(child, ptrace::Options::PTRACE_O_EXITKILL).is_ok();
                unsafe {
                    let b = [1u8];
                    let _ = libc::write(fds[1], b.as_ptr().cast(), 1);
                    libc::close(fds[1]);
                }
                loop {
                    match waitpid(child, Some(WaitPidFlag::__WALL)) {
                        Ok(WaitStatus::Exited(_, _)) | Ok(WaitStatus::Signaled(_, _, _)) => break,
                        Ok(_) => {
                            let _ = ptrace::cont(child, None);
                        }
                        Err(_) => break,
                    }
                }
                seized
            }
            Err(_) => {
                unsafe {
                    libc::close(fds[0]);
                    libc::close(fds[1]);
                }
                false
            }
        }
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PtraceGate {
    Run,
    Skip,
    Fail,
}

fn ptrace_required_by_env() -> bool {
    std::env::var("SYSCAGE_REQUIRE_PTRACE")
        .map(|v| {
            let trimmed = v.trim();
            matches!(trimmed, "1" | "true" | "TRUE" | "yes" | "YES")
        })
        .unwrap_or(false)
}

fn decide_ptrace_gate(permitted: bool, required: bool) -> PtraceGate {
    if permitted {
        PtraceGate::Run
    } else if required {
        PtraceGate::Fail
    } else {
        PtraceGate::Skip
    }
}

macro_rules! require_ptrace {
    () => {
        if !require_ptrace_or_skip(std::thread::current().name().unwrap_or("trace")) {
            return;
        }
    };
}

fn require_ptrace_or_skip(test_name: &str) -> bool {
    let permitted = ptrace_is_permitted();
    let required = ptrace_required_by_env();
    match decide_ptrace_gate(permitted, required) {
        PtraceGate::Run => true,
        PtraceGate::Skip => {
            eprintln!(
                "[syscage:skip] {test_name}: ptrace(PTRACE_SEIZE) is not permitted in this environment"
            );
            false
        }
        PtraceGate::Fail => panic!(
            "SYSCAGE_REQUIRE_PTRACE is enabled, but ptrace(PTRACE_SEIZE) is not permitted (test: {test_name}); check SYS_PTRACE capability or kernel.yama.ptrace_scope"
        ),
    }
}

#[test]
fn ptrace_gate_enforces_required_mode_and_reports_skips() {
    assert_eq!(decide_ptrace_gate(true, false), PtraceGate::Run);
    assert_eq!(decide_ptrace_gate(true, true), PtraceGate::Run);
    assert_eq!(decide_ptrace_gate(false, false), PtraceGate::Skip);
    assert_eq!(decide_ptrace_gate(false, true), PtraceGate::Fail);
}

#[test]
fn argv0_is_preserved_for_tracee() {
    require_ptrace!();
    let fixture = build_fixture("argv_probe");
    let output = run_syscage(&fixture, &["marker"]);

    assert!(output.contains("argc=2"));
    assert!(output.contains(&format!("argv[0]={}", fixture.display())));
    assert!(output.contains("argv[1]=marker"));
}

#[test]
fn prctl_filter_is_detected() {
    require_ptrace!();
    let output = run_syscage_with_flags(filters(), &["-v"], &[]);

    assert!(output.contains("prctl(PR_SET_SECCOMP)"));
    assert!(output.contains("return KILL_PROCESS"));
    assert!(output.contains("return ALLOW"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn seccomp_flags_are_reported() {
    require_ptrace!();
    let output = run_syscage_with_flags(filters(), &["-v"], &["tsync"]);

    assert!(output.contains("flags=0x1 [TSYNC]"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn poisoned_padding_does_not_break_program_length_parsing() {
    require_ptrace!();
    let fixture = build_fixture("seccomp_padding_poison");
    let output = run_syscage_with_flags(&fixture, &["-v"], &[]);

    assert!(output.contains("0000: 0x06 0x00 0x00 0x7fff0000  return ALLOW"));
    assert!(output.contains("Status: loaded"));
    assert!(!output.contains("capacity overflow"));
}

#[test]
fn jset_and_errno_are_decoded() {
    require_ptrace!();
    let output = run_syscage_with_flags(filters(), &["-v"], &["jset"]);

    assert!(output.contains("if ((A & 0x40000000) == 0) goto 0003"));
    assert!(output.contains("return ERRNO(1) [EPERM]"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn rejected_seccomp_filter_reports_failure_status() {
    require_ptrace!();
    let output = run_syscage(filters(), &["invalid"]);

    assert!(!output.contains("Default:"));
    assert!(output.contains("Status: failed (EINVAL"));
    assert!(!output.contains("Status: loaded"));
}

#[test]
fn forked_child_seccomp_filter_is_detected() {
    require_ptrace!();
    let fixture = build_fixture("seccomp_fork_child");
    let output = run_syscage_with_flags(&fixture, &["-v"], &[]);

    assert!(output.contains("Filter "));
    assert!(output.contains("PID:"));
    assert!(output.contains("return ALLOW"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn thread_seccomp_filter_is_detected() {
    require_ptrace!();
    let fixture = build_fixture_with_flags("seccomp_thread", &["-pthread"]);
    let output = run_syscage_with_flags(&fixture, &["-v"], &[]);

    assert!(output.contains("Filter "));
    assert!(output.contains("PID:"));
    assert!(output.contains("return ALLOW"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn strict_mode_seccomp_is_detected() {
    require_ptrace!();
    let fixture = build_fixture("seccomp_strict");
    let output = run_syscage_with_flags(&fixture, &["-v"], &[]);

    assert!(output.contains("prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)"));
    assert!(output.contains("Mode: strict"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn trace_stops_after_filter_by_default_and_supports_keep_running() {
    require_ptrace!();

    let default_output = run_syscage_with_flags(filters(), &["-v"], &[]);
    assert!(default_output.contains("prctl(PR_SET_SECCOMP)"));
    assert!(default_output.contains("Status: loaded"));
    assert!(default_output.contains("Stopping tracee after filter installation"));
    assert!(!default_output.contains("installed via prctl"));

    let keep_running_output = run_syscage_with_flags(filters(), &["-kv"], &[]);
    assert!(keep_running_output.contains("prctl(PR_SET_SECCOMP)"));
    assert!(keep_running_output.contains("Status: loaded"));
    assert!(!keep_running_output.contains("Stopping tracee after filter installation"));
    assert!(keep_running_output.contains("installed via prctl"));
}

#[test]
fn multi_filter_program_captures_all_filters_with_keep_running() {
    require_ptrace!();
    let fixture = build_fixture("seccomp_multi_filter");

    let default_output = run_syscage_with_flags(&fixture, &["-v"], &[]);
    assert_eq!(default_output.matches("Filter ").count(), 1);
    assert!(default_output.contains("flags=0x2 [LOG]"));

    let summary = run_syscage_with_flags(&fixture, &["-k"], &[]);
    assert!(summary.contains("Filter 1") && summary.contains("Filter 2"));
    assert!(summary.contains("both filters installed"));
    assert!(!summary.contains("Status: loaded") && !summary.contains("Child exit with 0"));
    let full_output = run_syscage_with_flags(&fixture, &["-kv"], &[]);
    assert_eq!(full_output.matches("Filter ").count(), 2);
    assert!(full_output.contains("flags=0x2 [LOG]"));
    assert!(full_output.contains("prctl(PR_SET_SECCOMP)"));
    assert!(full_output.contains("return ERRNO(1) [EPERM]"));
    assert!(full_output.contains("both filters installed"));
}

#[test]
fn seccomp_syscall_strict_mode_is_detected() {
    require_ptrace!();
    let output = run_syscage_with_flags(&build_fixture("seccomp_strict"), &["-v"], &["syscall"]);

    assert!(output.contains("seccomp(SECCOMP_SET_MODE_STRICT, flags=0)"));
    assert!(output.contains("Mode: strict"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn complex_bpf_program_is_disassembled_accurately() {
    require_ptrace!();
    let output = run_syscage_with_flags(filters(), &["-v"], &["complex"]);

    assert!(output.contains("A = args[0]_low"));
    assert!(output.contains("M[0] = A"));
    assert!(output.contains("A = A & 0xff"));
    assert!(output.contains("if (A > 0xff) goto 0007"));
    assert!(output.contains("return ALLOW"));
    assert!(output.contains("return ERRNO(13) [EACCES]"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn trace_color_controls_ansi_output() {
    require_ptrace!();

    // Piped stdout defaults to plain text without ANSI escapes.
    let piped = run_syscage(filters(), &[]);
    assert!(!piped.contains('\u{1b}'));

    let colored = run_syscage_with_flags(filters(), &["-v", "--color", "always"], &[]);
    assert!(colored.contains("\u{1b}[1;36m  Filter 1"));
    assert!(colored.contains("\u{1b}[31mreturn KILL_PROCESS\u{1b}[0m"));
    assert!(colored.contains("\u{1b}[32mreturn ALLOW\u{1b}[0m"));
    assert!(colored.contains("Status: \u{1b}[32mloaded\u{1b}[0m"));

    let no_color = run_syscage_with_flags(filters(), &["--no-color"], &[]);
    assert!(!no_color.contains('\u{1b}'));
}

#[test]
fn trace_json_outputs_structured_events_without_tracee_stdout_noise() {
    require_ptrace!();
    let args = [
        "prctl",
        "quoted \"arg\"",
        "line\nbreak",
        "path\\name",
        "中文",
    ];
    let output = run_syscage_with_flags(filters(), &["--json", "--keep-running"], &args);
    let report: serde_json::Value = serde_json::from_str(&output).unwrap();
    assert!(!output.contains("installed via prctl"));
    assert_eq!(report["args"], serde_json::json!(args));
    assert_eq!(report["timed_out"], false);
    assert_eq!(report["stopped_after_filter"], false);
    let event = &report["filters"][0];
    assert_eq!(event["source"], "prctl");
    assert_eq!(event["mode"], "filter");
    assert_eq!(event["status"], "loaded");
    assert_eq!(
        event["rules"][3],
        serde_json::json!({
            "line": 3, "code": "0x06", "jt": 0, "jf": 0,
            "k": "0x7fff0000", "comment": "return ALLOW"
        })
    );
}

#[test]
fn trace_timeout_aborts_hanging_tracee() {
    require_ptrace!();
    let stderr = run_syscage_failure(Path::new("/bin/sleep"), &["--timeout", "1"], &["--", "10"]);
    assert!(stderr.contains("tracing timed out after 1s"));
}

#[test]
fn trace_json_preserves_installs_on_timeout() {
    require_ptrace!();
    let fixture = build_fixture_with_flags("seccomp_fork_child", &["-DWAIT_AFTER_INSTALL"]);
    let output = Command::new(env!("CARGO_BIN_EXE_syscage"))
        .args(["trace", "-kj", "-t", "1"])
        .arg(fixture)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("tracing timed out after 1s"));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["timed_out"], true);
    assert_eq!(report["stopped_after_filter"], false);
    let filters = report["filters"].as_array().unwrap();
    assert_eq!(filters.len(), 1);
    assert_eq!(filters[0]["status"], "loaded");
    assert_ne!(filters[0]["pid"], report["pid"]);
    assert_eq!(filters[0]["rules"].as_array().unwrap().len(), 1);
    assert_eq!(filters[0]["rules"][0]["comment"], "return ALLOW");
}

#[test]
fn trace_missing_binary_reports_errno() {
    require_ptrace!();
    let missing = fixtures::output_dir().join("definitely-missing-binary");
    let stderr = run_syscage_failure(&missing, &[], &[]);
    assert!(stderr.contains("execvp failed (errno=2)"));
}

#[test]
fn tsync_conflict_is_reported_as_failed_with_tid_and_subsequent_retry_succeeds() {
    if !require_ptrace_or_skip(
        "tsync_conflict_is_reported_as_failed_with_tid_and_subsequent_retry_succeeds",
    ) {
        return;
    }
    let fixture = build_fixture_with_flags("seccomp_tsync_fail", &["-pthread"]);

    let text_output = run_syscage_with_flags(&fixture, &["-kv"], &[]);
    let conflict_tid: i64 = text_output
        .lines()
        .find_map(|line| line.strip_prefix("conflict_tid="))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|raw| raw.parse().ok())
        .expect("fixture should print conflict_tid");
    assert!(
        text_output.contains(&format!(
            "Status: failed (tsync conflict, tid={conflict_tid})"
        )),
        "expected tsync conflict status in output:\n{text_output}"
    );
    assert!(
        text_output.matches("Status: loaded").count() >= 2,
        "expected worker install and retried main install to load:\n{text_output}"
    );
    assert!(text_output.contains("second_rc=0"));

    let json_output = run_syscage_with_flags(&fixture, &["--keep-running", "--json"], &[]);
    assert!(json_output.contains("\"status_detail\": \"failed (tsync conflict, tid="));
    assert!(json_output.contains("\"errno\": null"));
    assert!(json_output.contains("\"failed_tid\": "));
    assert!(json_output.contains("\"status\": \"loaded\""));
}

#[test]
fn seccomp_and_prctl_dirty_upper32_bits_are_still_detected() {
    require_ptrace!();
    let fixture = build_fixture("seccomp_dirty_upper32");
    let output = run_syscage_with_flags(&fixture, &["-kv"], &[]);

    assert_eq!(
        output.matches("Filter ").count(),
        2,
        "both dirty-upper32 installs should be captured:\n{output}"
    );
    assert!(output.contains("flags=0x2 [LOG]"));
    assert!(!output.contains("unknown="));
    assert!(output.contains("prctl(PR_SET_SECCOMP)"));
    assert!(output.contains("dirty upper32 filters installed"));
}

#[test]
fn non_main_thread_exec_cleans_former_tid_and_traces_new_image() {
    require_ptrace!();
    let fixture = build_fixture_with_flags("seccomp_thread_exec", &["-pthread"]);
    let output = run_syscage_with_flags(&fixture, &["-kv"], &[]);

    assert!(output.contains("pre_exec_pid="));
    assert!(output.contains("post_exec_pid="));
    assert!(output.contains("Filter "));
    assert!(output.contains("Status: loaded"));
    assert!(output.contains("post_exec_filter_installed"));
    assert!(output.contains("Child exit with 0"));
}

#[test]
fn group_stop_waits_for_sigcont_before_resuming_tracee() {
    require_ptrace!();
    let fixture = build_fixture("seccomp_group_stop");
    let output = run_syscage_with_flags(&fixture, &["-kv"], &[]);

    let before_idx = output
        .find("before_stop")
        .expect("missing before_stop marker");
    let sigcont_idx = output
        .find("sending_sigcont")
        .expect("missing sending_sigcont marker");
    let after_idx = output
        .find("after_sigcont")
        .expect("missing after_sigcont marker");
    assert!(
        before_idx < sigcont_idx && sigcont_idx < after_idx,
        "tracee resumed before SIGCONT:\n{output}"
    );
    assert!(output.contains("Filter "));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn signal_killed_tracee_cleans_up_and_reports_signal() {
    require_ptrace!();
    let output = run_syscage_with_flags(filters(), &["--keep-running"], &["signal"]);

    assert!(output.contains("Status: failed (EINVAL"));
    assert!(output.contains("Child killed by SIGUSR1"));
}

#[test]
fn zero_timeout_disables_timer() {
    require_ptrace!();
    let syscage = env!("CARGO_BIN_EXE_syscage");
    let output = Command::new(syscage)
        .args(["trace", "--timeout", "0", "/bin/true"])
        .output()
        .unwrap();
    assert!(output.status.success());
}

#[test]
fn summary_views_count_shared_actions_and_keep_conditional_calls_separate() {
    require_ptrace!();
    let fixture = build_fixture("seccomp_summary");
    let full = run_syscage(&fixture, &[]);
    let compact = run_syscage_with_flags(&fixture, &["-q"], &[]);
    let verbose = run_syscage_with_flags(&fixture, &["-v"], &[]);
    for view in [&full, &compact, &verbose] {
        for item in [
            "read",
            "close",
            "ALLOW (2)",
            "CONDITIONAL (1)",
            "ERRNO (1)",
            "write",
            "getpid",
            "EPERM",
            "KILL_PROCESS",
            "Partial",
            "0006",
        ] {
            assert!(view.contains(item), "{item} missing in {view}");
        }
    }
    assert!(compact.lines().count() < full.lines().count());
    for hidden in [
        "PID",
        "Status:",
        "Source:",
        "Filter 1",
        "Stopping tracee",
        "Summary",
        "10 instructions",
        "loaded",
    ] {
        assert!(!full.contains(hidden), "{hidden} should be hidden: {full}");
    }
    for expected in [
        "Seccomp policy",
        "Analysis details",
        "write · args[0]_",
        "true → ALLOW",
        "false → ERRNO [EPERM]",
        "Explicit syscalls · 4",
    ] {
        assert!(full.contains(expected), "{expected} missing in {full}");
        assert!(!compact.contains(expected));
    }
    for view in [&full, &compact, &verbose] {
        assert!(!view.contains("use -v for full disassembly"));
        assert!(!view.contains(['█', '░']));
    }
    assert!(full.contains(&format!("getpid [#{}] → EPERM", libc::SYS_getpid)));
    assert!(compact.contains("getpid → EPERM"));
    assert!(!full.contains("EPERM (1)") && !compact.contains("EPERM (1)"));
    assert!(verbose.contains("→ EPERM (1)"));
    assert!(full.contains(&format!("write [#{}]", libc::SYS_write)));
    assert!(verbose.contains("10 instructions") && verbose.contains("Status: loaded"));
    assert!(compact.contains("Unresolved at 0006"));
    assert!(!full.contains("Disassembly") && verbose.contains("Disassembly"));
    let mut reference = None;
    for flags in [["-j"], ["-jv"], ["-jq"]] {
        let mut report: serde_json::Value =
            serde_json::from_str(&run_syscage_with_flags(&fixture, &flags, &[])).unwrap();
        let filter = &report["filters"][0];
        assert_eq!(filter["rules"].as_array().unwrap().len(), 10);
        let analysis = &filter["analysis"];
        assert_eq!(analysis["status"], "partial");
        assert_eq!(analysis["default_action"], "kill_process");
        assert_eq!(analysis["unresolved"], serde_json::json!([6]));
        let groups = &analysis["groups"];
        assert_eq!(groups["allow"].as_array().unwrap().len(), 2);
        assert_eq!(groups["conditional"][0]["nr"], libc::SYS_write);
        assert_eq!(groups["errno"][0]["data"], libc::EPERM);
        assert_eq!(filter["pid"], report["pid"]);
        assert_eq!(report["timed_out"], false);
        assert_eq!(report["stopped_after_filter"], true);
        // Each run starts a fresh process. All other fields must be identical.
        report["pid"] = serde_json::Value::Null;
        report["filters"][0]["pid"] = serde_json::Value::Null;
        if let Some(expected) = &reference {
            assert_eq!(&report, expected);
        } else {
            reference = Some(report);
        }
    }
}

#[test]
fn filter_reports_keep_layers_separate_and_rejected_rules_out_of_policy() {
    require_ptrace!();
    let report = |sample: &Path, args: &[&str]| -> serde_json::Value {
        serde_json::from_str(&run_syscage_with_flags(sample, &["-kj"], args)).unwrap()
    };
    let multi = report(&build_fixture("seccomp_multi_filter"), &[]);
    let layers = multi["filters"].as_array().unwrap();
    assert_eq!(layers.len(), 2);
    assert_eq!(layers[0]["analysis"]["groups"], serde_json::json!({}));
    assert_eq!(
        layers[1]["analysis"]["groups"]["errno"][0]["nr"],
        libc::SYS_ptrace
    );
    assert_eq!(layers[1]["analysis"]["status"], "complete");
    let rejected = report(filters(), &["invalid"]);
    assert_eq!(rejected["filters"][0]["status"], "failed");
    assert_eq!(rejected["filters"][0]["analysis"], serde_json::Value::Null);
    let complex = report(filters(), &["complex"]);
    assert_eq!(complex["filters"][0]["analysis"]["status"], "unsupported");
    assert!(complex["filters"][0]["analysis"]["default_action"].is_null());
}

#[test]
fn trace_output_failure_terminates_the_waiting_target_without_panicking() {
    require_ptrace!();
    let output = Command::new(env!("CARGO_BIN_EXE_syscage"))
        .args(["trace", "-qk", "-t", "2"])
        .arg(filters())
        .args(["--", "wait"])
        .stdout(
            std::fs::OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .unwrap(),
        )
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("os error 28"), "{stderr}");
    assert!(!stderr.contains("timed out"));
}
