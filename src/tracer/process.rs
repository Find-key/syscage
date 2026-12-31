use anyhow::{Context, Result, bail};
use nix::errno::Errno;
use nix::sys::ptrace;
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, fork};
use std::collections::HashSet;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

fn build_argv(program: &CString, args: &[String]) -> Result<Vec<CString>> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push(program.clone());
    for arg in args {
        argv.push(CString::new(arg.as_str()).context("argument contains NUL byte")?);
    }
    Ok(argv)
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

pub(super) fn waitpid_retry(pid: Pid, options: Option<WaitPidFlag>) -> nix::Result<WaitStatus> {
    loop {
        match waitpid(pid, options) {
            Err(Errno::EINTR) => continue,
            result => return result,
        }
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

pub(super) fn kill_and_reap_single(pid: Pid) {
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

pub(super) fn terminate_all_tracees(tracees: &HashSet<Pid>) {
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

fn create_cloexec_pipe() -> Result<(libc::c_int, libc::c_int)> {
    let mut fds = [0 as libc::c_int; 2];
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("pipe2 failed");
    }
    Ok((fds[0], fds[1]))
}

pub(super) fn spawn(
    binary: &str,
    args: &[String],
    redirect_stdout: bool,
) -> Result<(Pid, OwnedFd)> {
    let program = CString::new(binary).context("binary path contains NUL byte")?;
    let argv = build_argv(&program, args)?;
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
                redirect_stdout,
            );
        }
        Ok(ForkResult::Parent { child }) => {
            unsafe {
                libc::close(read_fd);
            }
            // The parent owns the only remaining write end after fork.
            Ok((child, unsafe { OwnedFd::from_raw_fd(write_fd) }))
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

pub(super) fn start(root_pid: Pid, ready_write_fd: OwnedFd) -> Result<()> {
    let ptrace_options = ptrace::Options::PTRACE_O_TRACESYSGOOD
        | ptrace::Options::PTRACE_O_EXITKILL
        | ptrace::Options::PTRACE_O_TRACEFORK
        | ptrace::Options::PTRACE_O_TRACEVFORK
        | ptrace::Options::PTRACE_O_TRACECLONE
        | ptrace::Options::PTRACE_O_TRACEEXEC;

    if let Err(err) = ptrace::seize(root_pid, ptrace_options) {
        drop(ready_write_fd);
        kill_and_reap_single(root_pid);
        return Err(err).context("failed to seize child with ptrace");
    }

    let signal_ok = write_all_retry(ready_write_fd.as_raw_fd(), &[1u8]);
    drop(ready_write_fd);
    if !signal_ok {
        kill_and_reap_single(root_pid);
        bail!("failed to signal tracee startup pipe");
    }

    loop {
        let status = match waitpid_retry(root_pid, Some(WaitPidFlag::__WALL)) {
            Ok(status) => status,
            Err(err) => {
                // ECHILD means there is no longer a child we can safely signal.
                if err != Errno::ECHILD {
                    kill_and_reap_single(root_pid);
                }
                return Err(err).context("failed to wait for child startup");
            }
        };
        match status {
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
                let res = if super::is_stopping_signal(sig) {
                    super::ptrace_listen(pid)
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

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn build_argv_includes_program_as_argv0() {
        let program = CString::new("/tmp/prog").unwrap();
        let argv = build_argv(&program, &[String::from("alpha"), String::from("beta")]).unwrap();

        let rendered: Vec<&str> = argv.iter().map(|arg| arg.to_str().unwrap()).collect();
        assert_eq!(rendered, vec!["/tmp/prog", "alpha", "beta"]);
    }
}
