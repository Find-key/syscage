use super::bpf::SockFilter;
use nix::errno::Errno;

#[derive(Clone, Copy, Debug)]
pub(crate) enum InstallSource {
    SeccompFilter { flags: u32 },
    PrctlFilter,
    SeccompStrict { flags: u32 },
    PrctlStrict,
}

impl InstallSource {
    pub(crate) fn is_strict(self) -> bool {
        matches!(self, Self::SeccompStrict { .. } | Self::PrctlStrict)
    }

    pub(crate) fn describe(self) -> String {
        match self {
            Self::PrctlFilter => "prctl(PR_SET_SECCOMP)".to_string(),
            Self::PrctlStrict => "prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT)".to_string(),
            Self::SeccompFilter { flags: 0 } => {
                "seccomp(SECCOMP_SET_MODE_FILTER, flags=0)".to_string()
            }
            Self::SeccompFilter { flags } => {
                format!(
                    "seccomp(SECCOMP_SET_MODE_FILTER, flags={flags:#x} [{}])",
                    describe_seccomp_flags(flags)
                )
            }
            Self::SeccompStrict { flags: 0 } => {
                "seccomp(SECCOMP_SET_MODE_STRICT, flags=0)".to_string()
            }
            Self::SeccompStrict { flags } => {
                format!("seccomp(SECCOMP_SET_MODE_STRICT, flags={flags:#x})")
            }
        }
    }
}

#[allow(clippy::unnecessary_cast)]
pub(crate) const fn seccomp_flag_u32(flag: libc::c_ulong) -> u32 {
    flag as u32
}

pub(crate) fn describe_seccomp_flags(flags: u32) -> String {
    let mut names = Vec::new();
    let mut known_mask = 0u32;

    let known = [
        (seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_TSYNC), "TSYNC"),
        (seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_LOG), "LOG"),
        (
            seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_SPEC_ALLOW),
            "SPEC_ALLOW",
        ),
        (
            seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_NEW_LISTENER),
            "NEW_LISTENER",
        ),
        (
            seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_TSYNC_ESRCH),
            "TSYNC_ESRCH",
        ),
        (
            seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV),
            "WAIT_KILLABLE_RECV",
        ),
    ];

    for (bit, name) in known {
        known_mask |= bit;
        if flags & bit != 0 {
            names.push(name.to_string());
        }
    }

    let unknown = flags & !known_mask;
    if unknown != 0 {
        names.push(format!("unknown={unknown:#x}"));
    }

    if names.is_empty() {
        "none".to_string()
    } else {
        names.join(", ")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct DecodedRule {
    pub(crate) line: usize,
    #[serde(flatten)]
    pub(crate) rule: SockFilter,
    pub(crate) comment: String,
}

pub(crate) enum PendingSeccomp {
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
pub(crate) enum InstallStatus {
    Loaded,
    LoadedListener(i64),
    TsyncFailed(i64),
    Failed(i32),
}

impl InstallStatus {
    pub(crate) fn from_syscall_exit(source: InstallSource, sval: i64, is_error: u8) -> Self {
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

    pub(crate) fn is_loaded(&self) -> bool {
        matches!(self, Self::Loaded | Self::LoadedListener(_))
    }

    pub(crate) fn describe(&self) -> String {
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

    pub(crate) fn errno(&self) -> Option<i32> {
        match self {
            Self::Failed(errno) => Some(*errno),
            _ => None,
        }
    }

    pub(crate) fn failed_tid(&self) -> Option<i64> {
        match self {
            Self::TsyncFailed(tid) => Some(*tid),
            _ => None,
        }
    }

    pub(crate) fn listener_fd(&self) -> Option<i64> {
        match self {
            Self::LoadedListener(fd) => Some(*fd),
            _ => None,
        }
    }
}

pub(crate) struct Installation {
    pub pid: i32,
    pub arch: Option<u32>,
    pub source: InstallSource,
    pub status: InstallStatus,
    pub rules: Option<Vec<DecodedRule>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn install_source_describes_flags_and_preserves_unknown_bits() {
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
    fn install_status_reflects_syscall_exit_outcome() {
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
    }
}
