use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn build_fixture(name: &str) -> PathBuf {
    build_fixture_with_flags(name, &[])
}

fn build_fixture_with_flags(name: &str, flags: &[&str]) -> PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let output_dir = repo_root().join("target").join("ptrace-fixtures");
    std::fs::create_dir_all(&output_dir).unwrap();

    let source = repo_root()
        .join("tests")
        .join("fixtures")
        .join(format!("{name}.c"));
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let binary = output_dir.join(format!("{name}-{}-{unique}", std::process::id()));

    let mut command = Command::new("cc");
    command.arg(&source).arg("-o").arg(&binary);
    command.args(flags);

    let status = command.status().unwrap();
    assert!(status.success(), "failed to compile fixture {name}");

    binary
}

fn run_syscage_with_flags(binary: &Path, flags: &[&str], extra_args: &[&str]) -> String {
    let syscage = env!("CARGO_BIN_EXE_syscage");
    let mut command = Command::new(syscage);
    command.arg("checkbox").args(flags).arg(binary);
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

fn ptrace_is_permitted() -> bool {
    use nix::sys::ptrace;
    use nix::sys::wait::{waitpid, WaitStatus};
    use nix::unistd::{fork, ForkResult};
    use std::sync::OnceLock;

    static PERMITTED: OnceLock<bool> = OnceLock::new();
    *PERMITTED.get_or_init(|| match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            let code = if ptrace::traceme().is_ok() { 0 } else { 1 };
            unsafe { libc::_exit(code) };
        }
        Ok(ForkResult::Parent { child }) => {
            matches!(waitpid(child, None), Ok(WaitStatus::Exited(_, 0)))
        }
        Err(_) => false,
    })
}

#[test]
fn argv0_is_preserved_for_tracee() {
    if !ptrace_is_permitted() {
        return;
    }
    let fixture = build_fixture("argv_probe");
    let output = run_syscage(&fixture, &["marker"]);

    assert!(output.contains("argc=2"));
    assert!(output.contains(&format!("argv[0]={}", fixture.display())));
    assert!(output.contains("argv[1]=marker"));
}

#[test]
fn prctl_filter_is_detected() {
    if !ptrace_is_permitted() {
        return;
    }
    let fixture = build_fixture("seccomp_prctl_allow");
    let output = run_syscage(&fixture, &[]);

    assert!(output.contains("prctl(PR_SET_SECCOMP)"));
    assert!(output.contains("return KILL_PROCESS"));
    assert!(output.contains("return ALLOW"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn seccomp_flags_are_reported() {
    if !ptrace_is_permitted() {
        return;
    }
    let fixture = build_fixture("seccomp_tsync_allow");
    let output = run_syscage(&fixture, &[]);

    assert!(output.contains("flags=0x1 [TSYNC]"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn poisoned_padding_does_not_break_program_length_parsing() {
    if !ptrace_is_permitted() {
        return;
    }
    let fixture = build_fixture("seccomp_padding_poison");
    let output = run_syscage(&fixture, &[]);

    assert!(output.contains("0000: 0x06 0x00 0x00 0x7fff0000  return ALLOW"));
    assert!(output.contains("Status: loaded"));
    assert!(!output.contains("capacity overflow"));
}

#[test]
fn jset_and_errno_are_decoded() {
    if !ptrace_is_permitted() {
        return;
    }
    let fixture = build_fixture("seccomp_jset_errno");
    let output = run_syscage(&fixture, &[]);

    assert!(output.contains("if ((A & 0x40000000) == 0) goto 0003"));
    assert!(output.contains("return ERRNO(1)"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn rejected_seccomp_filter_reports_failure_status() {
    if !ptrace_is_permitted() {
        return;
    }
    let fixture = build_fixture("seccomp_invalid_filter");
    let output = run_syscage(&fixture, &[]);

    assert!(output.contains("=== Seccomp filter detected ==="));
    assert!(output.contains("Status: failed (EINVAL"));
    assert!(!output.contains("Status: loaded"));
}

#[test]
fn forked_child_seccomp_filter_is_detected() {
    if !ptrace_is_permitted() {
        return;
    }
    let fixture = build_fixture("seccomp_fork_child");
    let output = run_syscage(&fixture, &[]);

    assert!(output.contains("=== Seccomp filter detected ==="));
    assert!(output.contains("PID:"));
    assert!(output.contains("return ALLOW"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn thread_seccomp_filter_is_detected() {
    if !ptrace_is_permitted() {
        return;
    }
    let fixture = build_fixture_with_flags("seccomp_thread", &["-pthread"]);
    let output = run_syscage(&fixture, &[]);

    assert!(output.contains("=== Seccomp filter detected ==="));
    assert!(output.contains("PID:"));
    assert!(output.contains("return ALLOW"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn strict_mode_seccomp_is_detected() {
    if !ptrace_is_permitted() {
        return;
    }
    let fixture = build_fixture("seccomp_strict");
    let output = run_syscage(&fixture, &[]);

    assert!(output.contains("prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)"));
    assert!(output.contains("Mode: strict"));
    assert!(output.contains("Status: loaded"));
}

#[test]
fn checkbox_stops_after_filter_by_default_and_supports_keep_running() {
    if !ptrace_is_permitted() {
        return;
    }
    let fixture = build_fixture("seccomp_prctl_allow");

    let default_output = run_syscage(&fixture, &[]);
    assert!(default_output.contains("prctl(PR_SET_SECCOMP)"));
    assert!(default_output.contains("Status: loaded"));
    assert!(default_output.contains("Stopping tracee after filter installation"));
    assert!(!default_output.contains("installed via prctl"));

    let keep_running_output = run_syscage_with_flags(&fixture, &["--keep-running"], &[]);
    assert!(keep_running_output.contains("prctl(PR_SET_SECCOMP)"));
    assert!(keep_running_output.contains("Status: loaded"));
    assert!(!keep_running_output.contains("Stopping tracee after filter installation"));
    assert!(keep_running_output.contains("installed via prctl"));
}
