mod bpf;
mod format;
mod reader;

use anyhow::{bail, Context, Result};
use nix::errno::Errno;
use nix::sys::ptrace;
use nix::sys::signal::Signal;
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{fork, ForkResult, Pid};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use syscalls::Sysno;

use crate::cli::ColorMode;
use crate::{json_escape, should_use_color};

use self::bpf::{
    seccomp_flag_u32, InstallSource, SockFilter, AARCH64, ARM, I386, RISCV64, X32_SYSCALL_BIT,
    X86_64,
};
use self::format::{disassemble_rules, format_program_with_options, DecodedRule};
use self::reader::read_filter_program;

const BOLD_CYAN: &str = "\x1b[1;36m";
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const YELLOW: &str = "\x1b[33m";
const RESET: &str = "\x1b[0m";

#[derive(Clone, Copy, Debug)]
pub struct TraceOptions {
    pub stop_after_filter: bool,
    pub timeout_secs: Option<u64>,
    pub json: bool,
    pub color: ColorMode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SeccompSyscallKind {
    Prctl,
    Seccomp,
}

enum PendingSeccomp {
    Filter {
        source: InstallSource,
        arch: u32,
        rules: Vec<SockFilter>,
    },
    Strict {
        source: InstallSource,
    },
    ReadError {
        source: InstallSource,
        error: String,
    },
}

#[derive(Debug, Eq, PartialEq)]
enum InstallStatus {
    Loaded,
    LoadedListener(i64),
    TsyncFailed(i64),
    Failed(i32),
}

impl InstallStatus {
    fn from_syscall_exit(source: InstallSource, sval: i64, is_error: u8) -> Self {
        if is_error != 0 {
            let errno = sval.checked_neg().unwrap_or(libc::EINVAL as i64) as i32;
            Self::Failed(errno)
        } else if matches!(
            source,
            InstallSource::SeccompFilter { flags }
                if flags & seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_NEW_LISTENER) != 0
        ) {
            Self::LoadedListener(sval)
        } else if matches!(
            source,
            InstallSource::SeccompFilter { flags }
                if flags & seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_TSYNC) != 0 && sval > 0
        ) {
            Self::TsyncFailed(sval)
        } else {
            Self::Loaded
        }
    }

    fn is_loaded(&self) -> bool {
        matches!(self, Self::Loaded | Self::LoadedListener(_))
    }

    fn describe(&self) -> String {
        match self {
            Self::Loaded => "loaded".to_string(),
            Self::LoadedListener(fd) => format!("loaded (listener fd={fd})"),
            Self::TsyncFailed(tid) => format!("failed (tsync conflict, tid={tid})"),
            Self::Failed(errno) => {
                let name = Errno::from_raw(*errno);
                format!("failed ({name:?}, errno={errno})")
            }
        }
    }

    fn describe_colored(&self, use_color: bool) -> String {
        let text = self.describe();
        if !use_color {
            return text;
        }
        match self {
            Self::Loaded | Self::LoadedListener(_) => format!("{GREEN}{text}{RESET}"),
            Self::TsyncFailed(_) | Self::Failed(_) => format!("{RED}{text}{RESET}"),
        }
    }

    fn errno(&self) -> Option<i32> {
        match self {
            Self::Failed(errno) => Some(*errno),
            _ => None,
        }
    }

    fn failed_tid(&self) -> Option<i64> {
        match self {
            Self::TsyncFailed(tid) => Some(*tid),
            _ => None,
        }
    }

    fn listener_fd(&self) -> Option<i64> {
        match self {
            Self::LoadedListener(fd) => Some(*fd),
            _ => None,
        }
    }
}

struct CapturedEvent {
    pid: i32,
    source: String,
    mode: &'static str,
    status: String,
    errno: Option<i32>,
    failed_tid: Option<i64>,
    listener_fd: Option<i64>,
    rules: Vec<DecodedRule>,
}

fn format_trace_json(
    binary: &str,
    args: &[String],
    root_pid: Pid,
    stopped_after_filter: bool,
    events: &[CapturedEvent],
) -> String {
    let args_json: Vec<String> = args.iter().map(|a| json_escape(a)).collect();
    let events_json: Vec<String> = events
        .iter()
        .map(|ev| {
            let rules_json: Vec<String> = ev
                .rules
                .iter()
                .map(|r| {
                    format!(
                        "        {{\"line\": {}, \"code\": {}, \"jt\": {}, \"jf\": {}, \"k\": {}, \"comment\": {}}}",
                        r.line,
                        json_escape(&format!("{:#04x}", r.rule.code)),
                        r.rule.jt,
                        r.rule.jf,
                        json_escape(&format!("{:#010x}", r.rule.k)),
                        json_escape(&r.comment),
                    )
                })
                .collect();
            let errno_str = match ev.errno {
                Some(code) => code.to_string(),
                None => "null".to_string(),
            };
            let failed_tid_str = match ev.failed_tid {
                Some(tid) => tid.to_string(),
                None => "null".to_string(),
            };
            let listener_fd_str = match ev.listener_fd {
                Some(fd) => fd.to_string(),
                None => "null".to_string(),
            };
            let rules_block = if rules_json.is_empty() {
                "[]".to_string()
            } else {
                format!("[\n{}\n      ]", rules_json.join(",\n"))
            };
            format!(
                "    {{\n      \"pid\": {},\n      \"source\": {},\n      \"mode\": {},\n      \"status\": {},\n      \"errno\": {},\n      \"failed_tid\": {},\n      \"listener_fd\": {},\n      \"rules\": {}\n    }}",
                ev.pid,
                json_escape(&ev.source),
                json_escape(ev.mode),
                json_escape(&ev.status),
                errno_str,
                failed_tid_str,
                listener_fd_str,
                rules_block,
            )
        })
        .collect();

    let events_block = if events_json.is_empty() {
        "[]".to_string()
    } else {
        format!("[\n{}\n  ]", events_json.join(",\n"))
    };

    format!(
        "{{\n  \"binary\": {},\n  \"args\": [{}],\n  \"root_pid\": {},\n  \"stopped_after_filter\": {},\n  \"events\": {}\n}}",
        json_escape(binary),
        args_json.join(", "),
        root_pid.as_raw(),
        stopped_after_filter,
        events_block,
    )
}

fn build_argv(program: &CString, args: &[String]) -> Result<Vec<CString>> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program.clone());
    for arg in args {
        argv.push(CString::new(arg.as_str()).context("argument contains NUL byte")?);
    }
    Ok(argv)
}

fn print_seccomp_program(
    pid: Pid,
    root_pid: Pid,
    source: InstallSource,
    arch: Option<u32>,
    rules: Option<&[SockFilter]>,
    status: &InstallStatus,
    use_color: bool,
) {
    println!();
    if use_color {
        println!("{BOLD_CYAN}=== Seccomp filter detected ==={RESET}");
    } else {
        println!("=== Seccomp filter detected ===");
    }
    if pid != root_pid {
        println!("PID: {pid}");
    }
    println!("Source: {}", source.describe());
    if source.is_strict() {
        if use_color {
            println!("{YELLOW}Mode: strict (only read, write, _exit, sigreturn allowed){RESET}");
        } else {
            println!("Mode: strict (only read, write, _exit, sigreturn allowed)");
        }
    } else if let Some(rules) = rules {
        print!("{}", format_program_with_options(rules, arch, use_color));
    }
    println!("Status: {}", status.describe_colored(use_color));
}

fn classify_seccomp_syscall(arch: u32, nr: u64) -> Option<(SeccompSyscallKind, bool)> {
    match arch {
        X86_64 => {
            let is_x32 = nr & X32_SYSCALL_BIT != 0;
            let raw_nr = if is_x32 { nr & !X32_SYSCALL_BIT } else { nr };
            let nr = usize::try_from(raw_nr).ok()?;
            match syscalls::x86_64::Sysno::new(nr)? {
                syscalls::x86_64::Sysno::prctl => Some((SeccompSyscallKind::Prctl, is_x32)),
                syscalls::x86_64::Sysno::seccomp => Some((SeccompSyscallKind::Seccomp, is_x32)),
                _ => None,
            }
        }
        I386 => {
            let nr = usize::try_from(nr).ok()?;
            match syscalls::x86::Sysno::new(nr)? {
                syscalls::x86::Sysno::prctl => Some((SeccompSyscallKind::Prctl, true)),
                syscalls::x86::Sysno::seccomp => Some((SeccompSyscallKind::Seccomp, true)),
                _ => None,
            }
        }
        AARCH64 => {
            let nr = usize::try_from(nr).ok()?;
            match syscalls::aarch64::Sysno::new(nr)? {
                syscalls::aarch64::Sysno::prctl => Some((SeccompSyscallKind::Prctl, false)),
                syscalls::aarch64::Sysno::seccomp => Some((SeccompSyscallKind::Seccomp, false)),
                _ => None,
            }
        }
        ARM => {
            let nr = usize::try_from(nr).ok()?;
            match syscalls::arm::Sysno::new(nr)? {
                syscalls::arm::Sysno::prctl => Some((SeccompSyscallKind::Prctl, true)),
                syscalls::arm::Sysno::seccomp => Some((SeccompSyscallKind::Seccomp, true)),
                _ => None,
            }
        }
        RISCV64 => {
            let nr = usize::try_from(nr).ok()?;
            match syscalls::riscv64::Sysno::new(nr)? {
                syscalls::riscv64::Sysno::prctl => Some((SeccompSyscallKind::Prctl, false)),
                syscalls::riscv64::Sysno::seccomp => Some((SeccompSyscallKind::Seccomp, false)),
                _ => None,
            }
        }
        _ => {
            let nr = usize::try_from(nr).ok()?;
            match Sysno::new(nr)? {
                Sysno::prctl => Some((SeccompSyscallKind::Prctl, false)),
                Sysno::seccomp => Some((SeccompSyscallKind::Seccomp, false)),
                _ => None,
            }
        }
    }
}

fn normalize_arg(value: u64, compat32: bool) -> u64 {
    if compat32 {
        value & 0xffff_ffff
    } else {
        value
    }
}

fn inspect_syscall_entry(pid: Pid, arch: u32, nr: u64, args: [u64; 6]) -> Option<PendingSeccomp> {
    let (kind, compat32) = classify_seccomp_syscall(arch, nr)?;
    let arg2 = normalize_arg(args[2], compat32);

    match kind {
        SeccompSyscallKind::Prctl if (args[0] as u32) == libc::PR_SET_SECCOMP as u32 => {
            let mode = normalize_arg(args[1], compat32);
            if mode == libc::SECCOMP_MODE_FILTER as u64 {
                let source = InstallSource::PrctlFilter;
                match read_filter_program(pid, arg2 as usize, compat32) {
                    Ok(rules) => Some(PendingSeccomp::Filter {
                        source,
                        arch,
                        rules,
                    }),
                    Err(err) => Some(PendingSeccomp::ReadError {
                        source,
                        error: format!("{err:#}"),
                    }),
                }
            } else if mode == libc::SECCOMP_MODE_STRICT as u64 {
                Some(PendingSeccomp::Strict {
                    source: InstallSource::PrctlStrict,
                })
            } else {
                None
            }
        }
        SeccompSyscallKind::Seccomp if (args[0] as u32) == libc::SECCOMP_SET_MODE_FILTER => {
            let flags = args[1] as u32;
            let source = InstallSource::SeccompFilter { flags };
            match read_filter_program(pid, arg2 as usize, compat32) {
                Ok(rules) => Some(PendingSeccomp::Filter {
                    source,
                    arch,
                    rules,
                }),
                Err(err) => Some(PendingSeccomp::ReadError {
                    source,
                    error: format!("{err:#}"),
                }),
            }
        }
        SeccompSyscallKind::Seccomp if (args[0] as u32) == libc::SECCOMP_SET_MODE_STRICT => {
            let flags = args[1] as u32;
            Some(PendingSeccomp::Strict {
                source: InstallSource::SeccompStrict { flags },
            })
        }
        _ => None,
    }
}

fn write_stderr_raw(message: &[u8]) {
    let mut written = 0;
    while written < message.len() {
        let rc = unsafe {
            libc::write(
                libc::STDERR_FILENO,
                message[written..].as_ptr().cast(),
                message.len() - written,
            )
        };
        if rc <= 0 {
            break;
        }
        written += rc as usize;
    }
}

fn write_stderr_with_errno(prefix: &[u8], errno: i32) {
    let mut buf = [0u8; 96];
    let mut pos = 0;

    let copy_slice = |buf: &mut [u8], pos: &mut usize, src: &[u8]| {
        let take = src.len().min(buf.len() - *pos);
        buf[*pos..*pos + take].copy_from_slice(&src[..take]);
        *pos += take;
    };

    copy_slice(&mut buf, &mut pos, prefix);
    copy_slice(&mut buf, &mut pos, b" (errno=");

    let mut digits = [0u8; 16];
    let mut dpos = digits.len();
    let mut val = errno.unsigned_abs();
    if val == 0 {
        dpos -= 1;
        digits[dpos] = b'0';
    } else {
        while val > 0 && dpos > 0 {
            dpos -= 1;
            digits[dpos] = b'0' + (val % 10) as u8;
            val /= 10;
        }
    }
    copy_slice(&mut buf, &mut pos, &digits[dpos..]);
    copy_slice(&mut buf, &mut pos, b")\n");
    write_stderr_raw(&buf[..pos]);
}

fn child_exec_seized(
    program: *const libc::c_char,
    argv_ptrs: *const *const libc::c_char,
    read_fd: libc::c_int,
    write_fd: libc::c_int,
    redirect_stdout_to_stderr: bool,
) -> ! {
    // Async-signal-safe only: no heap allocations or locks after fork().
    unsafe {
        libc::close(write_fd);
    }

    if redirect_stdout_to_stderr {
        unsafe {
            if libc::dup2(libc::STDERR_FILENO, libc::STDOUT_FILENO) < 0 {
                let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if devnull >= 0 {
                    libc::dup2(devnull, libc::STDOUT_FILENO);
                    libc::close(devnull);
                }
            }
        }
    }

    let mut ready = 0u8;
    loop {
        let rc = unsafe { libc::read(read_fd, (&mut ready as *mut u8).cast(), 1) };
        if rc == 1 {
            break;
        }
        if rc < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR {
                continue;
            }
        }
        unsafe {
            libc::close(read_fd);
            libc::_exit(1);
        }
    }

    unsafe {
        libc::close(read_fd);
        libc::execvp(program, argv_ptrs);
    }
    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    write_stderr_with_errno(b"execvp failed", err);
    unsafe {
        libc::_exit(127);
    }
}

fn waitpid_retry(pid: Pid, options: Option<WaitPidFlag>) -> nix::Result<WaitStatus> {
    loop {
        match waitpid(pid, options) {
            Err(Errno::EINTR) => continue,
            result => return result,
        }
    }
}

fn is_stopping_signal(signal: Signal) -> bool {
    matches!(
        signal,
        Signal::SIGSTOP | Signal::SIGTSTP | Signal::SIGTTIN | Signal::SIGTTOU
    )
}

fn ptrace_listen(pid: Pid) -> Result<()> {
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_LISTEN,
            pid.as_raw(),
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = Errno::last();
    if err == Errno::ESRCH {
        Ok(())
    } else {
        Err(err).with_context(|| format!("failed to call PTRACE_LISTEN on pid {pid}"))
    }
}

fn resume_syscall(pid: Pid, signal: Option<Signal>) -> Result<()> {
    match ptrace::syscall(pid, signal) {
        Ok(()) | Err(Errno::ESRCH) => Ok(()),
        Err(err) => Err(err).with_context(|| {
            format!("failed to resume pid {pid} with PTRACE_SYSCALL (signal={signal:?})")
        }),
    }
}

fn write_all_retry(fd: libc::c_int, buf: &[u8]) -> bool {
    let mut written = 0usize;
    while written < buf.len() {
        let rc = unsafe { libc::write(fd, buf[written..].as_ptr().cast(), buf.len() - written) };
        if rc > 0 {
            written += rc as usize;
        } else if rc < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR {
                continue;
            }
            return false;
        } else {
            return false;
        }
    }
    true
}

fn try_open_pidfd(pid: Pid) -> Option<OwnedFd> {
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid.as_raw(), 0 as libc::c_uint) };
    if fd >= 0 {
        Some(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
    } else {
        None
    }
}

fn send_sigkill_via_pidfd_or_pid(pid: Pid, pidfd: Option<&OwnedFd>) {
    if let Some(fd) = pidfd {
        use std::os::fd::AsRawFd;
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                fd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_uint,
            )
        };
        if rc == 0 {
            return;
        }
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == libc::ESRCH {
            return;
        }
    }
    unsafe {
        libc::kill(pid.as_raw(), libc::SIGKILL);
    }
}

fn kill_and_reap_single(pid: Pid) {
    unsafe {
        libc::kill(pid.as_raw(), libc::SIGKILL);
    }
    while let Ok(status) = waitpid_retry(pid, Some(WaitPidFlag::__WALL)) {
        match status {
            WaitStatus::Exited(_, _) | WaitStatus::Signaled(_, _, _) => break,
            WaitStatus::Stopped(tid, _)
            | WaitStatus::PtraceSyscall(tid)
            | WaitStatus::PtraceEvent(tid, _, _) => unsafe {
                libc::kill(tid.as_raw(), libc::SIGKILL);
            },
            _ => {}
        }
    }
}

fn terminate_all_tracees(tracees: &HashSet<Pid>) {
    for &tid in tracees {
        unsafe {
            libc::kill(tid.as_raw(), libc::SIGKILL);
        }
    }
    while let Ok(status) = waitpid_retry(Pid::from_raw(-1), Some(WaitPidFlag::__WALL)) {
        match status {
            WaitStatus::Stopped(tid, _)
            | WaitStatus::PtraceSyscall(tid)
            | WaitStatus::PtraceEvent(tid, _, _) => unsafe {
                libc::kill(tid.as_raw(), libc::SIGKILL);
            },
            _ => {}
        }
    }
}

struct TimeoutWatchdog {
    done: Arc<(Mutex<bool>, Condvar)>,
    timed_out: Arc<AtomicBool>,
    tracked_pids: Arc<Mutex<HashMap<Pid, Option<OwnedFd>>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TimeoutWatchdog {
    fn start(root_pid: Pid, timeout_secs: Option<u64>) -> Self {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let timed_out = Arc::new(AtomicBool::new(false));
        let mut initial = HashMap::new();
        initial.insert(root_pid, try_open_pidfd(root_pid));
        let tracked_pids = Arc::new(Mutex::new(initial));

        let handle = timeout_secs.map(|secs| {
            let done = Arc::clone(&done);
            let timed_out = Arc::clone(&timed_out);
            let tracked_pids = Arc::clone(&tracked_pids);

            std::thread::spawn(move || {
                let (lock, cvar) = &*done;
                let guard = lock.lock().unwrap();
                let (guard, _) = cvar
                    .wait_timeout_while(guard, Duration::from_secs(secs), |finished| !*finished)
                    .unwrap();
                if !*guard {
                    if let Ok(pids) = tracked_pids.lock() {
                        if !pids.is_empty() {
                            timed_out.store(true, Ordering::SeqCst);
                            for (&pid, pidfd) in pids.iter() {
                                send_sigkill_via_pidfd_or_pid(pid, pidfd.as_ref());
                            }
                        }
                    }
                }
            })
        });

        Self {
            done,
            timed_out,
            tracked_pids,
            handle,
        }
    }

    fn track(&self, pid: Pid) {
        if let Ok(mut pids) = self.tracked_pids.lock() {
            pids.entry(pid).or_insert_with(|| try_open_pidfd(pid));
        }
    }

    fn untrack(&self, pid: Pid) {
        if let Ok(mut pids) = self.tracked_pids.lock() {
            pids.remove(&pid);
        }
    }

    fn is_timed_out(&self) -> bool {
        self.timed_out.load(Ordering::SeqCst)
    }

    fn stop_in_place(&mut self) {
        let (lock, cvar) = &*self.done;
        if let Ok(mut finished) = lock.lock() {
            *finished = true;
            cvar.notify_all();
        }
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        if let Ok(mut pids) = self.tracked_pids.lock() {
            pids.clear();
        }
    }
}

impl Drop for TimeoutWatchdog {
    fn drop(&mut self) {
        self.stop_in_place();
    }
}

fn create_cloexec_pipe() -> Result<(libc::c_int, libc::c_int)> {
    let mut fds = [0 as libc::c_int; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("pipe2 failed");
    }
    Ok((fds[0], fds[1]))
}

pub fn check(binary: String, args: Vec<String>, options: TraceOptions) -> Result<()> {
    if !options.json {
        println!("[*] Executing: {binary}");
        if !args.is_empty() {
            println!("[*] With args: {args:?}");
        }
    }

    let program = CString::new(binary.as_str()).context("binary path contains NUL byte")?;
    let argv = build_argv(&program, &args)?;
    let argv_ptrs: Vec<*const libc::c_char> = argv
        .iter()
        .map(|arg| arg.as_ptr())
        .chain(std::iter::once(std::ptr::null()))
        .collect();
    let (read_fd, write_fd) = create_cloexec_pipe()?;

    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            child_exec_seized(
                program.as_ptr(),
                argv_ptrs.as_ptr(),
                read_fd,
                write_fd,
                options.json,
            );
        }
        Ok(ForkResult::Parent { child }) => {
            unsafe {
                libc::close(read_fd);
            }
            trace_child(child, write_fd, &binary, &args, options)
        }
        Err(err) => {
            unsafe {
                libc::close(read_fd);
                libc::close(write_fd);
            }
            Err(err).context("fork failed")
        }
    }
}

struct ExitSink<'a> {
    root_pid: Pid,
    options: TraceOptions,
    use_color: bool,
    captured_events: &'a mut Vec<CapturedEvent>,
    trace_errors: &'a mut Vec<String>,
}

fn handle_pending_exit(
    tid: Pid,
    pending: PendingSeccomp,
    sval: i64,
    is_error: u8,
    sink: &mut ExitSink<'_>,
) -> bool {
    match pending {
        PendingSeccomp::Filter {
            source,
            arch,
            rules,
        } => {
            let outcome = InstallStatus::from_syscall_exit(source, sval, is_error);
            if sink.options.json {
                sink.captured_events.push(CapturedEvent {
                    pid: tid.as_raw(),
                    source: source.describe(),
                    mode: "filter",
                    status: outcome.describe(),
                    errno: outcome.errno(),
                    failed_tid: outcome.failed_tid(),
                    listener_fd: outcome.listener_fd(),
                    rules: disassemble_rules(&rules, Some(arch)),
                });
            } else {
                print_seccomp_program(
                    tid,
                    sink.root_pid,
                    source,
                    Some(arch),
                    Some(&rules),
                    &outcome,
                    sink.use_color,
                );
            }
            sink.options.stop_after_filter && outcome.is_loaded()
        }
        PendingSeccomp::Strict { source } => {
            let outcome = InstallStatus::from_syscall_exit(source, sval, is_error);
            if sink.options.json {
                sink.captured_events.push(CapturedEvent {
                    pid: tid.as_raw(),
                    source: source.describe(),
                    mode: "strict",
                    status: outcome.describe(),
                    errno: outcome.errno(),
                    failed_tid: outcome.failed_tid(),
                    listener_fd: outcome.listener_fd(),
                    rules: Vec::new(),
                });
            } else {
                print_seccomp_program(
                    tid,
                    sink.root_pid,
                    source,
                    None,
                    None,
                    &outcome,
                    sink.use_color,
                );
            }
            sink.options.stop_after_filter && outcome.is_loaded()
        }
        PendingSeccomp::ReadError { source, error } => {
            let outcome = InstallStatus::from_syscall_exit(source, sval, is_error);
            if !outcome.is_loaded() {
                if sink.options.json {
                    sink.captured_events.push(CapturedEvent {
                        pid: tid.as_raw(),
                        source: source.describe(),
                        mode: "filter",
                        status: outcome.describe(),
                        errno: outcome.errno(),
                        failed_tid: outcome.failed_tid(),
                        listener_fd: outcome.listener_fd(),
                        rules: Vec::new(),
                    });
                } else {
                    print_seccomp_program(
                        tid,
                        sink.root_pid,
                        source,
                        None,
                        None,
                        &outcome,
                        sink.use_color,
                    );
                }
                false
            } else {
                sink.trace_errors.push(error);
                sink.options.stop_after_filter
            }
        }
    }
}

fn get_event_pid(tid: Pid) -> Option<Pid> {
    let raw = ptrace::getevent(tid).ok()?;
    #[allow(clippy::useless_conversion)]
    let pid = i32::try_from(raw).ok()?;
    (pid > 0).then_some(Pid::from_raw(pid))
}

fn cleanup_exec_state(
    tid: Pid,
    former_tid: Option<Pid>,
    started_tracees: &mut HashSet<Pid>,
    pending_filters: &mut HashMap<Pid, PendingSeccomp>,
    watchdog: &TimeoutWatchdog,
) {
    pending_filters.remove(&tid);
    if let Some(old_tid) = former_tid {
        if old_tid.as_raw() > 0 && old_tid != tid {
            started_tracees.remove(&old_tid);
            watchdog.untrack(old_tid);
            pending_filters.remove(&old_tid);
        }
    }
    started_tracees.insert(tid);
    watchdog.track(tid);
}

fn trace_child(
    root_pid: Pid,
    ready_write_fd: libc::c_int,
    binary: &str,
    args: &[String],
    options: TraceOptions,
) -> Result<()> {
    let use_color = !options.json && should_use_color(options.color);
    if !options.json {
        println!("Monitoring child process PID: {root_pid}");
    }

    let ptrace_options = ptrace::Options::PTRACE_O_TRACESYSGOOD
        | ptrace::Options::PTRACE_O_EXITKILL
        | ptrace::Options::PTRACE_O_TRACEFORK
        | ptrace::Options::PTRACE_O_TRACEVFORK
        | ptrace::Options::PTRACE_O_TRACECLONE
        | ptrace::Options::PTRACE_O_TRACEEXEC;

    if let Err(err) = ptrace::seize(root_pid, ptrace_options) {
        unsafe {
            libc::close(ready_write_fd);
        }
        kill_and_reap_single(root_pid);
        return Err(err).context("failed to seize child with ptrace");
    }

    let signal_ok = write_all_retry(ready_write_fd, &[1u8]);
    unsafe {
        libc::close(ready_write_fd);
    }
    if !signal_ok {
        kill_and_reap_single(root_pid);
        bail!("failed to signal tracee startup pipe");
    }

    loop {
        match waitpid_retry(root_pid, Some(WaitPidFlag::__WALL))
            .context("failed to wait for child startup")?
        {
            WaitStatus::PtraceEvent(pid, _, event)
                if event == ptrace::Event::PTRACE_EVENT_EXEC as i32 =>
            {
                if let Err(err) = ptrace::syscall(pid, None) {
                    kill_and_reap_single(root_pid);
                    return Err(err).context("failed to resume child after startup exec");
                }
                break;
            }
            WaitStatus::PtraceEvent(pid, sig, event)
                if event == ptrace::Event::PTRACE_EVENT_STOP as i32 =>
            {
                let res = if is_stopping_signal(sig) {
                    ptrace_listen(pid)
                } else {
                    ptrace::cont(pid, None)
                        .or_else(|e| if e == Errno::ESRCH { Ok(()) } else { Err(e) })
                        .context("failed to continue child during startup")
                };
                if let Err(err) = res {
                    kill_and_reap_single(root_pid);
                    return Err(err);
                }
            }
            WaitStatus::Stopped(pid, sig) => {
                if let Err(err) = ptrace::cont(pid, sig) {
                    if err != Errno::ESRCH {
                        kill_and_reap_single(root_pid);
                        return Err(err).context("failed to forward signal during startup");
                    }
                }
            }
            WaitStatus::Exited(_, status) => {
                bail!("child exited before tracing started with status {status}");
            }
            WaitStatus::Signaled(_, signal, _) => {
                bail!("child died before tracing started with signal {signal:?}");
            }
            status => {
                kill_and_reap_single(root_pid);
                bail!("unexpected child startup status: {status:?}");
            }
        }
    }

    let mut watchdog = TimeoutWatchdog::start(root_pid, options.timeout_secs);

    let mut started_tracees: HashSet<Pid> = HashSet::from([root_pid]);
    let mut pending_filters: HashMap<Pid, PendingSeccomp> = HashMap::new();
    let mut captured_events: Vec<CapturedEvent> = Vec::new();
    let mut trace_errors = Vec::new();
    let mut stopped_after_filter = false;
    let mut timed_out = false;

    let loop_result: Result<()> = loop {
        if stopped_after_filter {
            watchdog.stop_in_place();
            if !options.json {
                println!("Stopping tracee after filter installation");
            }
            terminate_all_tracees(&started_tracees);
            break Ok(());
        }
        if watchdog.is_timed_out() {
            timed_out = true;
            watchdog.stop_in_place();
            terminate_all_tracees(&started_tracees);
            break Ok(());
        }

        let status = match waitpid_retry(Pid::from_raw(-1), Some(WaitPidFlag::__WALL)) {
            Ok(status) => status,
            Err(Errno::ECHILD) => {
                watchdog.stop_in_place();
                timed_out = watchdog.is_timed_out();
                break Ok(());
            }
            Err(err) => break Err(err).context("waitpid failed while tracing child"),
        };

        match status {
            WaitStatus::Exited(tid, exit_status) => {
                started_tracees.remove(&tid);
                watchdog.untrack(tid);
                pending_filters.remove(&tid);
                if !options.json && tid == root_pid {
                    println!("Child exit with {exit_status}");
                }
            }
            WaitStatus::Signaled(tid, signal, _) => {
                started_tracees.remove(&tid);
                watchdog.untrack(tid);
                pending_filters.remove(&tid);
                if !options.json && !watchdog.is_timed_out() && tid == root_pid {
                    println!("Child killed by {signal:?}");
                }
            }
            WaitStatus::PtraceSyscall(tid) => {
                started_tracees.insert(tid);
                watchdog.track(tid);
                match ptrace::syscall_info(tid) {
                    Ok(info) => match info.op {
                        libc::PTRACE_SYSCALL_INFO_ENTRY => {
                            let entry = unsafe { info.u.entry };
                            if let Some(pending) =
                                inspect_syscall_entry(tid, info.arch, entry.nr, entry.args)
                            {
                                pending_filters.insert(tid, pending);
                            }
                        }
                        libc::PTRACE_SYSCALL_INFO_EXIT => {
                            let exit = unsafe { info.u.exit };
                            if let Some(pending) = pending_filters.remove(&tid) {
                                let mut sink = ExitSink {
                                    root_pid,
                                    options,
                                    use_color,
                                    captured_events: &mut captured_events,
                                    trace_errors: &mut trace_errors,
                                };
                                if handle_pending_exit(
                                    tid,
                                    pending,
                                    exit.sval,
                                    exit.is_error,
                                    &mut sink,
                                ) {
                                    stopped_after_filter = true;
                                    continue;
                                }
                            }
                        }
                        _ => {}
                    },
                    Err(Errno::ESRCH) => {
                        started_tracees.remove(&tid);
                        watchdog.untrack(tid);
                        pending_filters.remove(&tid);
                        continue;
                    }
                    Err(err) => {
                        trace_errors.push(format!("failed to fetch syscall info for {tid}: {err}"));
                    }
                }
                if let Err(err) = resume_syscall(tid, None) {
                    break Err(err);
                }
            }
            WaitStatus::PtraceEvent(tid, signal, event) => {
                started_tracees.insert(tid);
                watchdog.track(tid);
                if event == ptrace::Event::PTRACE_EVENT_EXEC as i32 {
                    let former_tid = get_event_pid(tid);
                    cleanup_exec_state(
                        tid,
                        former_tid,
                        &mut started_tracees,
                        &mut pending_filters,
                        &watchdog,
                    );
                    if let Err(err) = resume_syscall(tid, None) {
                        break Err(err);
                    }
                } else if event == ptrace::Event::PTRACE_EVENT_FORK as i32
                    || event == ptrace::Event::PTRACE_EVENT_VFORK as i32
                    || event == ptrace::Event::PTRACE_EVENT_CLONE as i32
                {
                    if let Some(child_tid) = get_event_pid(tid) {
                        started_tracees.insert(child_tid);
                        watchdog.track(child_tid);
                    }
                    if let Err(err) = resume_syscall(tid, None) {
                        break Err(err);
                    }
                } else if event == ptrace::Event::PTRACE_EVENT_STOP as i32 {
                    let res = if is_stopping_signal(signal) {
                        ptrace_listen(tid)
                    } else {
                        resume_syscall(tid, None)
                    };
                    if let Err(err) = res {
                        break Err(err);
                    }
                } else if let Err(err) = resume_syscall(tid, None) {
                    break Err(err);
                }
            }
            WaitStatus::Stopped(tid, signal) => {
                started_tracees.insert(tid);
                watchdog.track(tid);
                if let Err(err) = resume_syscall(tid, Some(signal)) {
                    break Err(err);
                }
            }
            WaitStatus::Continued(_) | WaitStatus::StillAlive => {}
        }
    };

    watchdog.stop_in_place();
    if let Err(err) = loop_result {
        terminate_all_tracees(&started_tracees);
        return Err(err);
    }

    if timed_out {
        let secs = options.timeout_secs.unwrap_or(0);
        bail!("tracing timed out after {secs}s");
    }

    if options.json {
        println!(
            "{}",
            format_trace_json(
                binary,
                args,
                root_pid,
                stopped_after_filter,
                &captured_events
            )
        );
    }

    if trace_errors.is_empty() {
        Ok(())
    } else {
        bail!(
            "tracing completed with errors:\n{}",
            trace_errors.join("\n")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{
        bpf::{InstallSource, SockFilter, BPF_JMP_JEQ_K, BPF_JMP_JSET_K, BPF_LD_W_ABS, BPF_RET_K},
        build_argv,
        format::format_program,
    };
    use std::ffi::CString;

    #[test]
    fn build_argv_includes_program_as_argv0() {
        let program = CString::new("/tmp/prog").unwrap();
        let argv = build_argv(&program, &[String::from("alpha"), String::from("beta")]).unwrap();

        let rendered: Vec<&str> = argv.iter().map(|arg| arg.to_str().unwrap()).collect();
        assert_eq!(rendered, vec!["/tmp/prog", "alpha", "beta"]);
    }

    #[test]
    fn format_program_handles_jset_with_bitmask_semantics() {
        let rules = [
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 4,
            },
            SockFilter {
                code: BPF_JMP_JSET_K,
                jt: 1,
                jf: 0,
                k: 0x4000_0000,
            },
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
        ];

        let output = format_program(&rules);
        assert!(output.contains("0000: 0x20 0x00 0x00 0x00000004  A = arch"));
        assert!(output.contains("if ((A & 0x40000000) != 0) goto 0003"));
    }

    #[test]
    fn format_program_keeps_branch_targets_wide() {
        let mut rules = Vec::new();
        for _ in 0..260 {
            rules.push(SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            });
        }
        rules[258] = SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: 1,
        };

        let output = format_program(&rules);
        assert!(output.contains("0258: 0x15 0x01 0x00 0x00000001  if (A == 0x1) goto 0260"));
    }

    #[test]
    fn install_source_describes_flags_and_preserves_unknown_bits() {
        use super::bpf::seccomp_flag_u32;

        let description = InstallSource::SeccompFilter {
            flags: seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_TSYNC)
                | seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_LOG)
                | 0x8000,
        }
        .describe();

        assert!(description.contains("TSYNC"));
        assert!(description.contains("LOG"));
        assert!(description.contains("unknown=0x8000"));
    }

    #[test]
    fn filter_program_header_reads_only_len_and_pointer_bytes() {
        let len = 1u16;
        #[cfg(target_pointer_width = "64")]
        let filter_ptr = 0x1122_3344_5566_7788usize;
        #[cfg(target_pointer_width = "32")]
        let filter_ptr = 0x1122_3344usize;
        let mut bytes = vec![0x41u8; std::mem::size_of::<libc::sock_fprog>()];

        let len_offset = std::mem::offset_of!(libc::sock_fprog, len);
        let ptr_offset = std::mem::offset_of!(libc::sock_fprog, filter);

        bytes[len_offset..len_offset + std::mem::size_of::<u16>()]
            .copy_from_slice(&len.to_ne_bytes());
        bytes[ptr_offset..ptr_offset + std::mem::size_of::<usize>()]
            .copy_from_slice(&filter_ptr.to_ne_bytes());

        let parsed_len =
            u16::from_ne_bytes(bytes[len_offset..len_offset + 2].try_into().unwrap()) as usize;
        let parsed_ptr = usize::from_ne_bytes(
            bytes[ptr_offset..ptr_offset + std::mem::size_of::<usize>()]
                .try_into()
                .unwrap(),
        );

        assert_eq!(parsed_len, 1);
        assert_eq!(parsed_ptr, filter_ptr);
    }

    #[test]
    fn install_status_reflects_syscall_exit_outcome() {
        use super::{
            bpf::{seccomp_flag_u32, X32_SYSCALL_BIT, X86_64},
            classify_seccomp_syscall, InstallStatus, SeccompSyscallKind,
        };

        let ok = InstallStatus::from_syscall_exit(InstallSource::PrctlFilter, 0, 0);
        assert_eq!(ok, InstallStatus::Loaded);
        assert!(ok.is_loaded());
        assert_eq!(ok.describe(), "loaded");
        assert_eq!(ok.errno(), None);
        assert_eq!(ok.failed_tid(), None);
        assert_eq!(ok.listener_fd(), None);

        let listener = InstallStatus::from_syscall_exit(
            InstallSource::SeccompFilter {
                flags: seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_NEW_LISTENER),
            },
            7,
            0,
        );
        assert_eq!(listener, InstallStatus::LoadedListener(7));
        assert!(listener.is_loaded());
        assert_eq!(listener.describe(), "loaded (listener fd=7)");
        assert_eq!(listener.errno(), None);
        assert_eq!(listener.failed_tid(), None);
        assert_eq!(listener.listener_fd(), Some(7));

        let tsync_ok = InstallStatus::from_syscall_exit(
            InstallSource::SeccompFilter {
                flags: seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_TSYNC),
            },
            0,
            0,
        );
        assert_eq!(tsync_ok, InstallStatus::Loaded);
        assert!(tsync_ok.is_loaded());

        let tsync_conflict = InstallStatus::from_syscall_exit(
            InstallSource::SeccompFilter {
                flags: seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_TSYNC),
            },
            1234,
            0,
        );
        assert_eq!(tsync_conflict, InstallStatus::TsyncFailed(1234));
        assert!(!tsync_conflict.is_loaded());
        assert_eq!(
            tsync_conflict.describe(),
            "failed (tsync conflict, tid=1234)"
        );
        assert!(tsync_conflict.describe_colored(true).contains("\x1b[31m"));
        assert_eq!(tsync_conflict.errno(), None);
        assert_eq!(tsync_conflict.failed_tid(), Some(1234));
        assert_eq!(tsync_conflict.listener_fd(), None);

        let tsync_esrch = InstallStatus::from_syscall_exit(
            InstallSource::SeccompFilter {
                flags: seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_TSYNC)
                    | seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_TSYNC_ESRCH),
            },
            -(libc::ESRCH as i64),
            1,
        );
        assert_eq!(tsync_esrch, InstallStatus::Failed(libc::ESRCH));
        assert!(!tsync_esrch.is_loaded());
        assert_eq!(tsync_esrch.errno(), Some(libc::ESRCH));
        assert_eq!(tsync_esrch.failed_tid(), None);

        let failed = InstallStatus::from_syscall_exit(
            InstallSource::SeccompFilter { flags: 0 },
            -(libc::EINVAL as i64),
            1,
        );
        assert_eq!(failed, InstallStatus::Failed(libc::EINVAL));
        assert!(!failed.is_loaded());
        assert!(failed.describe().contains("failed"));
        assert!(failed.describe().contains("EINVAL"));
        assert_eq!(failed.errno(), Some(libc::EINVAL));
        assert_eq!(failed.failed_tid(), None);

        assert_eq!(
            classify_seccomp_syscall(X86_64, X32_SYSCALL_BIT | 317),
            Some((SeccompSyscallKind::Seccomp, true))
        );
        assert_eq!(
            classify_seccomp_syscall(X86_64, X32_SYSCALL_BIT | 157),
            Some((SeccompSyscallKind::Prctl, true))
        );
    }

    #[test]
    fn format_program_tracks_arch_context_and_resets_after_alu() {
        use super::bpf::{
            BPF_ALU, BPF_AND, BPF_K, BPF_LD_IMM, BPF_MISC_TAX, BPF_MISC_TXA, BPF_RET_A, BPF_ST,
            I386,
        };

        let rules = [
            // 0: A = arch
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 4,
            },
            // 1: if (A != ARCH_I386) goto 0006
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 4,
                k: I386,
            },
            // 2: A = sys_number
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
            // 3: if (A == execve) goto 0006   (11 is execve on i386, munmap on x86_64)
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 2,
                jf: 0,
                k: 11,
            },
            // 4: A = A & 0xff (clears SyscallNr load_target)
            SockFilter {
                code: BPF_ALU | BPF_AND | BPF_K,
                jt: 0,
                jf: 0,
                k: 0xff,
            },
            // 5: if (A == 0xb) goto 0006 (must NOT decode 0xb as execve after ALU)
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 0,
                k: 11,
            },
            // 6: extra instructions
            SockFilter {
                code: BPF_LD_IMM,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
            SockFilter {
                code: BPF_ST,
                jt: 0,
                jf: 0,
                k: 0,
            },
            SockFilter {
                code: BPF_MISC_TAX,
                jt: 0,
                jf: 0,
                k: 0,
            },
            SockFilter {
                code: BPF_MISC_TXA,
                jt: 0,
                jf: 0,
                k: 0,
            },
            SockFilter {
                code: BPF_RET_A,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ];

        let output = format_program(&rules);
        assert!(output.contains("0001: 0x15 0x00 0x04 0x40000003  if (A != ARCH_I386) goto 0006"));
        assert!(output.contains("0003: 0x15 0x02 0x00 0x0000000b  if (A == execve) goto 0006"));
        assert!(output.contains("0004: 0x54 0x00 0x00 0x000000ff  A = A & 0xff"));
        assert!(output.contains("0005: 0x15 0x00 0x00 0x0000000b  if (A == 0xb) continue"));
        assert!(output.contains("0006: 0x00 0x00 0x00 0x7fff0000  A = 0x7fff0000"));
        assert!(output.contains("0007: 0x02 0x00 0x00 0x00000000  M[0] = A"));
        assert!(output.contains("0008: 0x07 0x00 0x00 0x00000000  X = A"));
        assert!(output.contains("0009: 0x87 0x00 0x00 0x00000000  A = X"));
        assert!(output.contains("0010: 0x16 0x00 0x00 0x00000000  return A"));
    }

    #[test]
    fn format_program_rejects_high_byte_opcodes_and_respects_initial_arch_and_color() {
        use super::{bpf::I386, format::format_program_with_options, normalize_arg};

        assert_eq!(normalize_arg(0xffff_ffff_0000_0016, true), 0x16);
        assert_eq!(
            normalize_arg(0xffff_ffff_0000_0016, false),
            0xffff_ffff_0000_0016
        );

        let rules = [
            // 0: A = sys_number (no arch check in filter; should inherit initial_arch = I386)
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
            // 1: 11 is execve on i386
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 1,
                jf: 0,
                k: 11,
            },
            // 2: malformed high-byte opcode must decode as raw rule, not ALU
            SockFilter {
                code: 0x0104,
                jt: 0,
                jf: 0,
                k: 1,
            },
            // 3: ERRNO(1) [EPERM]
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32),
            },
        ];

        let colored = format_program_with_options(&rules, Some(I386), true);
        assert!(colored.contains("if (A == execve) goto 0003"));
        assert!(colored.contains("raw rule: code=0x0104"));
        assert!(colored.contains("\x1b[33mreturn ERRNO(1) [EPERM]\x1b[0m"));
    }

    #[test]
    fn tsync_failure_then_success_retains_both_events_and_stops_only_on_success() {
        use super::{
            bpf::{InstallSource, SockFilter, BPF_RET_K, X86_64},
            format_trace_json, handle_pending_exit, ExitSink, PendingSeccomp, TraceOptions,
        };
        use crate::cli::ColorMode;
        use nix::unistd::Pid;

        let rules = vec![SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        }];
        let tsync_source = InstallSource::SeccompFilter {
            flags: super::bpf::seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_TSYNC),
        };
        let options = TraceOptions {
            stop_after_filter: true,
            timeout_secs: None,
            json: true,
            color: ColorMode::Never,
        };
        let root_pid = Pid::from_raw(1000);
        let mut events = Vec::new();
        let mut errors = Vec::new();

        {
            let mut sink = ExitSink {
                root_pid,
                options,
                use_color: false,
                captured_events: &mut events,
                trace_errors: &mut errors,
            };

            // 1. TSYNC conflict (positive tid=1234, is_error=0) -> must NOT trigger stop.
            let should_stop_first = handle_pending_exit(
                root_pid,
                PendingSeccomp::Filter {
                    source: tsync_source,
                    arch: X86_64,
                    rules: rules.clone(),
                },
                1234,
                0,
                &mut sink,
            );
            assert!(!should_stop_first);

            // 2. Subsequent successful TSYNC install (sval=0, is_error=0) -> MUST trigger stop.
            let should_stop_second = handle_pending_exit(
                root_pid,
                PendingSeccomp::Filter {
                    source: tsync_source,
                    arch: X86_64,
                    rules,
                },
                0,
                0,
                &mut sink,
            );
            assert!(should_stop_second);

            // 3. ReadError where kernel still loaded the filter MUST also request stop.
            let should_stop_read_err = handle_pending_exit(
                root_pid,
                PendingSeccomp::ReadError {
                    source: InstallSource::PrctlFilter,
                    error: "synthetic read error".to_string(),
                },
                0,
                0,
                &mut sink,
            );
            assert!(should_stop_read_err);
        }

        assert_eq!(events.len(), 2);
        assert_eq!(errors.len(), 1);
        assert_eq!(events[0].status, "failed (tsync conflict, tid=1234)");
        assert_eq!(events[0].errno, None);
        assert_eq!(events[0].failed_tid, Some(1234));
        assert_eq!(events[1].status, "loaded");
        assert_eq!(events[1].errno, None);
        assert_eq!(events[1].failed_tid, None);

        let json = format_trace_json("./demo", &[], root_pid, true, &events);
        assert!(json.contains("\"status\": \"failed (tsync conflict, tid=1234)\""));
        assert!(json.contains("\"errno\": null"));
        assert!(json.contains("\"failed_tid\": 1234"));
        assert!(json.contains("\"status\": \"loaded\""));
        assert!(json.contains("\"failed_tid\": null"));
    }

    #[test]
    fn cleanup_exec_state_removes_former_tid_and_stale_pending_entries() {
        use super::{cleanup_exec_state, InstallSource, PendingSeccomp, TimeoutWatchdog};
        use nix::unistd::Pid;
        use std::collections::{HashMap, HashSet};

        let leader = Pid::from_raw(2001);
        let worker = Pid::from_raw(2002);

        let watchdog = TimeoutWatchdog::start(leader, None);
        watchdog.track(worker);

        let mut started_tracees = HashSet::from([leader, worker]);
        let mut pending_filters = HashMap::new();
        pending_filters.insert(
            leader,
            PendingSeccomp::Strict {
                source: InstallSource::PrctlStrict,
            },
        );
        pending_filters.insert(
            worker,
            PendingSeccomp::Strict {
                source: InstallSource::PrctlStrict,
            },
        );

        cleanup_exec_state(
            leader,
            Some(worker),
            &mut started_tracees,
            &mut pending_filters,
            &watchdog,
        );

        assert!(started_tracees.contains(&leader));
        assert!(!started_tracees.contains(&worker));
        assert!(pending_filters.is_empty());
        let tracked = watchdog.tracked_pids.lock().unwrap();
        assert!(tracked.contains_key(&leader));
        assert!(!tracked.contains_key(&worker));
    }

    #[test]
    fn watchdog_does_not_flag_timeout_after_all_tracees_are_untracked() {
        use super::TimeoutWatchdog;
        use nix::unistd::Pid;

        let pid = Pid::from_raw(999_999);
        let mut watchdog = TimeoutWatchdog::start(pid, Some(1));
        watchdog.untrack(pid);
        std::thread::sleep(std::time::Duration::from_millis(1150));
        watchdog.stop_in_place();
        assert!(!watchdog.is_timed_out());
    }
}
