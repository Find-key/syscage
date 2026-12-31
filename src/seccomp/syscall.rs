use super::bpf::{AARCH64, ARM, I386, RISCV64, X32_SYSCALL_BIT, X86_64};
use super::model::InstallSource;
use syscalls::{Sysno, aarch64, arm, riscv64, x86, x86_64};

pub(super) fn name(nr: u32, arch: u32) -> Option<&'static str> {
    let nr = nr as usize;
    match arch {
        X86_64 => x86_64::Sysno::new(nr).map(|s| s.name()),
        I386 => x86::Sysno::new(nr).map(|s| s.name()),
        AARCH64 => aarch64::Sysno::new(nr).map(|s| s.name()),
        ARM => arm::Sysno::new(nr).map(|s| s.name()),
        RISCV64 => riscv64::Sysno::new(nr).map(|s| s.name()),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SeccompSyscallKind {
    Prctl,
    Seccomp,
}

fn classify_seccomp_syscall(arch: u32, nr: u64) -> Option<(SeccompSyscallKind, bool)> {
    let x32 = arch == X86_64 && nr & X32_SYSCALL_BIT != 0;
    let nr = if x32 { nr & !X32_SYSCALL_BIT } else { nr };
    // This runs on every syscall entry. Only two numbers can install a policy.
    let (prctl, seccomp) = match arch {
        X86_64 => (x86_64::Sysno::prctl as u64, x86_64::Sysno::seccomp as u64),
        I386 => (x86::Sysno::prctl as u64, x86::Sysno::seccomp as u64),
        AARCH64 => (aarch64::Sysno::prctl as u64, aarch64::Sysno::seccomp as u64),
        ARM => (arm::Sysno::prctl as u64, arm::Sysno::seccomp as u64),
        RISCV64 => (riscv64::Sysno::prctl as u64, riscv64::Sysno::seccomp as u64),
        _ => (Sysno::prctl as u64, Sysno::seccomp as u64),
    };
    let kind = if nr == prctl {
        SeccompSyscallKind::Prctl
    } else if nr == seccomp {
        SeccompSyscallKind::Seccomp
    } else {
        return None;
    };
    Some((kind, x32 || matches!(arch, I386 | ARM)))
}

fn normalize_arg(value: u64, compat32: bool) -> u64 {
    if compat32 { value & 0xffff_ffff } else { value }
}

pub(crate) struct InstallCall {
    pub source: InstallSource,
    pub address: usize,
    pub compat32: bool,
}

pub(crate) fn identify(arch: u32, nr: u64, args: [u64; 6]) -> Option<InstallCall> {
    let (kind, compat32) = classify_seccomp_syscall(arch, nr)?;
    let flags = args[1] as u32;
    let source = match (kind, args[0] as u32) {
        (SeccompSyscallKind::Prctl, op) if op == libc::PR_SET_SECCOMP as u32 => {
            match normalize_arg(args[1], compat32) {
                mode if mode == libc::SECCOMP_MODE_FILTER as u64 => InstallSource::PrctlFilter,
                mode if mode == libc::SECCOMP_MODE_STRICT as u64 => InstallSource::PrctlStrict,
                _ => return None,
            }
        }
        (SeccompSyscallKind::Seccomp, libc::SECCOMP_SET_MODE_FILTER) => {
            InstallSource::SeccompFilter { flags }
        }
        (SeccompSyscallKind::Seccomp, libc::SECCOMP_SET_MODE_STRICT) => {
            InstallSource::SeccompStrict { flags }
        }
        _ => return None,
    };
    Some(InstallCall {
        source,
        address: normalize_arg(args[2], compat32) as usize,
        compat32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn syscall_names_respect_architecture_specific_gaps() {
        for arch in [X86_64, I386, AARCH64, ARM, RISCV64] {
            assert_eq!(name(462, arch), Some("mseal"));
            assert_eq!(name(469, arch), Some("file_setattr"));
            assert_eq!(name(470, arch), None);
        }
        assert_eq!(name(335, X86_64), Some("uretprobe"));
        assert_eq!(name(336, X86_64), Some("uprobe"));
        assert_eq!(name(84, AARCH64), Some("sync_file_range"));
        assert_eq!(name(79, RISCV64), Some("newfstatat"));
        assert_eq!(name(38, RISCV64), None);
        assert_eq!(name(403, RISCV64), None);
        assert_eq!(name(462, 0), None);
    }

    #[test]
    fn x32_syscalls_and_compat_arguments() {
        assert_eq!(normalize_arg(0xffff_ffff_0000_0016, true), 0x16);
        assert_eq!(
            normalize_arg(0xffff_ffff_0000_0016, false),
            0xffff_ffff_0000_0016
        );
        assert_eq!(
            classify_seccomp_syscall(X86_64, X32_SYSCALL_BIT | 317),
            Some((SeccompSyscallKind::Seccomp, true))
        );
        assert_eq!(
            classify_seccomp_syscall(X86_64, X32_SYSCALL_BIT | 157),
            Some((SeccompSyscallKind::Prctl, true))
        );
    }
}
