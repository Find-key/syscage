pub(crate) mod analysis;
pub(crate) use disasm::{describe_arch_const, describe_condition};
pub(crate) mod bpf;
mod disasm;
pub(crate) mod model;
pub(crate) mod syscall;

use model::{InstallStatus, Installation, PendingSeccomp};

#[derive(Debug)]
pub(crate) struct LoadedWithoutRules(pub String);

impl PendingSeccomp {
    /// A successful but unreadable install still counts for the stop policy.
    pub(crate) fn complete(
        self,
        pid: i32,
        value: i64,
        is_error: u8,
    ) -> Result<Installation, LoadedWithoutRules> {
        let source = match &self {
            Self::Filter { source, .. }
            | Self::Strict { source }
            | Self::ReadError { source, .. } => *source,
        };
        let status = InstallStatus::from_syscall_exit(source, value, is_error);
        let (arch, rules) = match self {
            Self::Filter { arch, rules, .. } => (
                Some(arch),
                Some(disasm::disassemble_rules(&rules, Some(arch))),
            ),
            Self::ReadError { error, .. } if status.is_loaded() => {
                return Err(LoadedWithoutRules(error));
            }
            Self::Strict { .. } | Self::ReadError { .. } => (None, None),
        };
        Ok(Installation {
            pid,
            arch,
            source,
            status,
            rules,
        })
    }
}

#[cfg(test)]
mod disasm_tests;
#[cfg(test)]
pub(crate) use disasm::disassemble_rules;
