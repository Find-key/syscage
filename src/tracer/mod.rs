mod process;
mod reader;
mod watchdog;

use crate::seccomp::{
    LoadedWithoutRules,
    model::{Installation, PendingSeccomp},
    syscall,
};
use anyhow::{Context, Result, bail};
use nix::errno::Errno;
use nix::sys::ptrace;
use nix::sys::signal::Signal;
use nix::sys::wait::{WaitPidFlag, WaitStatus};
use nix::unistd::Pid;
use process::{terminate_all_tracees, waitpid_retry};
use std::collections::{HashMap, HashSet};
use watchdog::TimeoutWatchdog;

pub(crate) struct TraceOptions {
    pub stop_after_filter: bool,
    pub timeout_secs: Option<u64>,
    pub redirect_stdout: bool,
}

impl TraceOptions {
    fn should_stop(&self, result: &Result<Installation, LoadedWithoutRules>) -> bool {
        self.stop_after_filter
            && match result {
                Ok(event) => event.status.is_loaded(),
                Err(LoadedWithoutRules(_)) => true,
            }
    }
}

pub(crate) enum TraceEvent {
    Started(i32),
    Installation(Installation),
    Exited(i32),
    Signaled(Signal),
    Stopping,
}

pub(crate) struct TraceSummary {
    pub root_pid: i32,
    pub stopped_after_filter: bool,
    pub timed_out: bool,
    pub errors: Vec<String>,
}

fn inspect_syscall_entry(pid: Pid, arch: u32, nr: u64, args: [u64; 6]) -> Option<PendingSeccomp> {
    let call = syscall::identify(arch, nr, args)?;
    let source = call.source;
    if source.is_strict() {
        return Some(PendingSeccomp::Strict { source });
    }
    Some(
        match reader::read_filter_program(pid, call.address, call.compat32) {
            Ok(rules) => PendingSeccomp::Filter {
                source,
                arch,
                rules,
            },
            Err(err) => PendingSeccomp::ReadError {
                source,
                error: format!("{err:#}"),
            },
        },
    )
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

fn get_event_pid(tid: Pid) -> Option<Pid> {
    let raw = ptrace::getevent(tid).ok()?;
    #[allow(clippy::useless_conversion)]
    let pid = i32::try_from(raw).ok()?;
    (pid > 0).then_some(Pid::from_raw(pid))
}

fn register_tracee(tracees: &mut HashSet<Pid>, watchdog: &TimeoutWatchdog, tid: Pid) {
    // Most stops are syscall entry/exit for a thread we already track.
    if tracees.insert(tid) {
        watchdog.track(tid);
    }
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
    register_tracee(started_tracees, watchdog, tid);
}

pub(crate) fn trace(
    binary: &str,
    args: &[String],
    options: TraceOptions,
    mut emit: impl FnMut(TraceEvent) -> Result<()>,
) -> Result<TraceSummary> {
    let (root_pid, ready_write_fd) = process::spawn(binary, args, options.redirect_stdout)?;
    let startup = emit(TraceEvent::Started(root_pid.as_raw())).and_then(|()| {
        TimeoutWatchdog::start(root_pid, options.timeout_secs)
            .context("failed to start timeout watchdog")
    });
    let mut watchdog = match startup {
        Ok(watchdog) => watchdog,
        Err(err) => {
            drop(ready_write_fd);
            process::kill_and_reap_single(root_pid);
            return Err(err);
        }
    };
    if let Err(err) = process::start(root_pid, ready_write_fd) {
        watchdog.stop_in_place();
        if watchdog.is_timed_out() {
            bail!(
                "tracing timed out after {}s",
                options.timeout_secs.unwrap_or(0)
            );
        }
        return Err(err);
    }

    let mut started_tracees: HashSet<Pid> = HashSet::from([root_pid]);
    let mut pending_filters: HashMap<Pid, PendingSeccomp> = HashMap::new();

    let mut trace_errors = Vec::new();
    let mut stopped_after_filter = false;
    let mut timed_out = false;

    let loop_result: Result<()> = loop {
        if stopped_after_filter {
            watchdog.stop_in_place();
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

        let resume_result = match status {
            WaitStatus::Exited(tid, exit_status) => {
                started_tracees.remove(&tid);
                watchdog.untrack(tid);
                pending_filters.remove(&tid);
                if tid == root_pid {
                    if let Err(err) = emit(TraceEvent::Exited(exit_status)) {
                        break Err(err);
                    }
                }
                continue;
            }
            WaitStatus::Signaled(tid, signal, _) => {
                started_tracees.remove(&tid);
                watchdog.untrack(tid);
                pending_filters.remove(&tid);
                if !watchdog.is_timed_out() && tid == root_pid {
                    if let Err(err) = emit(TraceEvent::Signaled(signal)) {
                        break Err(err);
                    }
                }
                continue;
            }
            WaitStatus::PtraceSyscall(tid) => {
                register_tracee(&mut started_tracees, &watchdog, tid);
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
                                let result =
                                    pending.complete(tid.as_raw(), exit.sval, exit.is_error);
                                stopped_after_filter = options.should_stop(&result);
                                match result {
                                    Ok(event) => {
                                        if let Err(err) = emit(TraceEvent::Installation(event)) {
                                            break Err(err);
                                        }
                                    }
                                    Err(LoadedWithoutRules(error)) => trace_errors.push(error),
                                }
                                if stopped_after_filter {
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
                        // Continuing would silently miss policy changes on later stops.
                        break Err(err)
                            .with_context(|| format!("failed to fetch syscall info for {tid}"));
                    }
                }
                resume_syscall(tid, None)
            }
            WaitStatus::PtraceEvent(tid, signal, event) => {
                register_tracee(&mut started_tracees, &watchdog, tid);
                if event == ptrace::Event::PTRACE_EVENT_EXEC as i32 {
                    let former_tid = get_event_pid(tid);
                    cleanup_exec_state(
                        tid,
                        former_tid,
                        &mut started_tracees,
                        &mut pending_filters,
                        &watchdog,
                    );
                } else if event == ptrace::Event::PTRACE_EVENT_FORK as i32
                    || event == ptrace::Event::PTRACE_EVENT_VFORK as i32
                    || event == ptrace::Event::PTRACE_EVENT_CLONE as i32
                {
                    if let Some(child_tid) = get_event_pid(tid) {
                        register_tracee(&mut started_tracees, &watchdog, child_tid);
                    }
                }
                if event == ptrace::Event::PTRACE_EVENT_STOP as i32 && is_stopping_signal(signal) {
                    ptrace_listen(tid)
                } else {
                    resume_syscall(tid, None)
                }
            }
            WaitStatus::Stopped(tid, signal) => {
                register_tracee(&mut started_tracees, &watchdog, tid);
                resume_syscall(tid, Some(signal))
            }
            WaitStatus::Continued(_) | WaitStatus::StillAlive => continue,
        };
        if let Err(err) = resume_result {
            break Err(err);
        }
    };

    watchdog.stop_in_place();
    if let Err(err) = loop_result {
        terminate_all_tracees(&started_tracees);
        return Err(err);
    }

    if stopped_after_filter {
        emit(TraceEvent::Stopping)?;
    }
    Ok(TraceSummary {
        root_pid: root_pid.as_raw(),
        stopped_after_filter,
        timed_out,
        errors: trace_errors,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn unreadable_filter_stops_only_when_loaded_and_requested() {
        use super::{PendingSeccomp, TraceOptions};
        use crate::seccomp::model::InstallSource;
        let pending = || PendingSeccomp::ReadError {
            source: InstallSource::PrctlFilter,
            error: "synthetic read error".into(),
        };
        let loaded = pending().complete(1000, 0, 0);
        let rejected = pending().complete(1000, -(libc::EINVAL as i64), 1);
        assert!(loaded.is_err());
        assert!(rejected.is_ok());
        for stop_after_filter in [true, false] {
            let options = TraceOptions {
                stop_after_filter,
                timeout_secs: None,
                redirect_stdout: false,
            };
            assert_eq!(options.should_stop(&loaded), stop_after_filter);
            assert!(!options.should_stop(&rejected));
        }
    }

    #[test]
    fn cleanup_exec_state_removes_former_tid_and_stale_pending_entries() {
        use super::{PendingSeccomp, TimeoutWatchdog, cleanup_exec_state};
        use crate::seccomp::model::InstallSource;
        use nix::unistd::Pid;
        use std::collections::{HashMap, HashSet};

        let leader = Pid::from_raw(i32::MAX - 1);
        let worker = Pid::from_raw(i32::MAX);

        let watchdog = TimeoutWatchdog::start(leader, Some(60)).unwrap();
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

        assert!(watchdog.tracks(leader));
        assert!(!watchdog.tracks(worker));
    }
}
