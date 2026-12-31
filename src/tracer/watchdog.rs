use nix::unistd::Pid;
use std::collections::HashMap;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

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

pub(super) struct TimeoutWatchdog {
    done: Arc<(Mutex<bool>, Condvar)>,
    timed_out: Arc<AtomicBool>,
    tracked_pids: Arc<Mutex<HashMap<Pid, Option<OwnedFd>>>>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl TimeoutWatchdog {
    #[cfg(test)]
    pub(super) fn tracks(&self, pid: Pid) -> bool {
        self.tracked_pids.lock().unwrap().contains_key(&pid)
    }

    pub(super) fn start(root_pid: Pid, timeout_secs: Option<u64>) -> std::io::Result<Self> {
        let done = Arc::new((Mutex::new(false), Condvar::new()));
        let timed_out = Arc::new(AtomicBool::new(false));
        let mut initial = HashMap::new();
        if timeout_secs.is_some() {
            initial.insert(root_pid, try_open_pidfd(root_pid));
        }
        let tracked_pids = Arc::new(Mutex::new(initial));

        let handle = timeout_secs
            .map(|secs| {
                let done = Arc::clone(&done);
                let timed_out = Arc::clone(&timed_out);
                let tracked_pids = Arc::clone(&tracked_pids);

                std::thread::Builder::new().spawn(move || {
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
            })
            .transpose()?;

        Ok(Self {
            done,
            timed_out,
            tracked_pids,
            handle,
        })
    }

    pub(super) fn track(&self, pid: Pid) {
        if self.handle.is_none() {
            return;
        }
        if let Ok(mut pids) = self.tracked_pids.lock() {
            pids.entry(pid).or_insert_with(|| try_open_pidfd(pid));
        }
    }

    pub(super) fn untrack(&self, pid: Pid) {
        if self.handle.is_none() {
            return;
        }
        if let Ok(mut pids) = self.tracked_pids.lock() {
            pids.remove(&pid);
        }
    }

    pub(super) fn is_timed_out(&self) -> bool {
        self.timed_out.load(Ordering::SeqCst)
    }

    pub(super) fn stop_in_place(&mut self) {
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

#[cfg(test)]
mod tests {
    #[test]
    fn disabled_watchdog_skips_root_and_new_tasks() {
        let pid = nix::unistd::Pid::this();
        let watchdog = super::TimeoutWatchdog::start(pid, None).unwrap();
        assert!(!watchdog.tracks(pid));
        watchdog.track(pid);
        assert!(!watchdog.tracks(pid));
    }

    #[test]
    fn watchdog_does_not_flag_timeout_after_all_tracees_are_untracked() {
        use super::TimeoutWatchdog;
        use nix::unistd::Pid;

        let pid = Pid::from_raw(999_999);
        let mut watchdog = TimeoutWatchdog::start(pid, Some(1)).unwrap();
        watchdog.untrack(pid);
        std::thread::sleep(std::time::Duration::from_millis(1150));
        watchdog.stop_in_place();
        assert!(!watchdog.is_timed_out());
    }
}
