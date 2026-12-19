use std::mem::size_of;

pub(crate) const AUDIT_ARCH_LE: u32 = 0x4000_0000;
pub(crate) const X32_SYSCALL_BIT: u64 = 0x4000_0000;

pub(crate) const X86_64: u32 = 0xc000_003e;
pub(crate) const I386: u32 = 0x4000_0003;
pub(crate) const AARCH64: u32 = 0xc000_00b7;
pub(crate) const ARM: u32 = 0x4000_0028;
pub(crate) const RISCV64: u32 = 0xc000_00f3;
pub(crate) const RISCV32: u32 = 0x4000_00f3;
pub(crate) const MIPS: u32 = 0x0000_0008;
pub(crate) const MIPSEL: u32 = 0x4000_0008;
pub(crate) const MIPS64: u32 = 0x8000_0008;
pub(crate) const MIPSEL64: u32 = 0xc000_0008;
pub(crate) const PPC64: u32 = 0x8000_0015;
pub(crate) const PPC64LE: u32 = 0xc000_0015;
pub(crate) const S390X: u32 = 0x8000_0016;

// Instruction classes (code & 0x07)
pub(crate) const BPF_CLASS_MASK: u16 = 0x07;
pub(crate) const BPF_LD: u16 = 0x00;
pub(crate) const BPF_LDX: u16 = 0x01;
pub(crate) const BPF_ST: u16 = 0x02;
pub(crate) const BPF_STX: u16 = 0x03;
pub(crate) const BPF_ALU: u16 = 0x04;
pub(crate) const BPF_JMP: u16 = 0x05;
pub(crate) const BPF_RET: u16 = 0x06;
pub(crate) const BPF_MISC: u16 = 0x07;

// Size (code & 0x18)
pub(crate) const BPF_W: u16 = 0x00;

// Mode (code & 0xe0)
pub(crate) const BPF_IMM: u16 = 0x00;
pub(crate) const BPF_ABS: u16 = 0x20;
pub(crate) const BPF_MEM: u16 = 0x60;
pub(crate) const BPF_LEN: u16 = 0x80;

// ALU ops (code & 0xf0)
pub(crate) const BPF_OP_MASK: u16 = 0xf0;
pub(crate) const BPF_ADD: u16 = 0x00;
pub(crate) const BPF_SUB: u16 = 0x10;
pub(crate) const BPF_MUL: u16 = 0x20;
pub(crate) const BPF_DIV: u16 = 0x30;
pub(crate) const BPF_OR: u16 = 0x40;
pub(crate) const BPF_AND: u16 = 0x50;
pub(crate) const BPF_LSH: u16 = 0x60;
pub(crate) const BPF_RSH: u16 = 0x70;
pub(crate) const BPF_NEG: u16 = 0x80;
pub(crate) const BPF_MOD: u16 = 0x90;
pub(crate) const BPF_XOR: u16 = 0xa0;

// JMP ops (code & 0xf0)
pub(crate) const BPF_JA: u16 = 0x00;
pub(crate) const BPF_JEQ: u16 = 0x10;
pub(crate) const BPF_JGT: u16 = 0x20;
pub(crate) const BPF_JGE: u16 = 0x30;
pub(crate) const BPF_JSET: u16 = 0x40;

// Source (code & 0x08) / RET source (code & 0x18)
pub(crate) const BPF_SRC_MASK: u16 = 0x08;
pub(crate) const BPF_K: u16 = 0x00;
pub(crate) const BPF_X: u16 = 0x08;
pub(crate) const BPF_A: u16 = 0x10;

// MISC ops
pub(crate) const BPF_TAX: u16 = 0x00;
pub(crate) const BPF_TXA: u16 = 0x80;

// Common composite opcodes
pub(crate) const BPF_LD_W_ABS: u16 = BPF_LD | BPF_W | BPF_ABS;
pub(crate) const BPF_LD_W_LEN: u16 = BPF_LD | BPF_W | BPF_LEN;
pub(crate) const BPF_LD_IMM: u16 = BPF_LD | BPF_IMM;
pub(crate) const BPF_LD_MEM: u16 = BPF_LD | BPF_MEM;
pub(crate) const BPF_LDX_W_LEN: u16 = BPF_LDX | BPF_W | BPF_LEN;
pub(crate) const BPF_LDX_IMM: u16 = BPF_LDX | BPF_IMM;
pub(crate) const BPF_LDX_MEM: u16 = BPF_LDX | BPF_MEM;
pub(crate) const BPF_RET_K: u16 = BPF_RET | BPF_K;
pub(crate) const BPF_RET_A: u16 = BPF_RET | BPF_A;
pub(crate) const BPF_JMP_JA: u16 = BPF_JMP | BPF_JA;
pub(crate) const BPF_JMP_JEQ_K: u16 = BPF_JMP | BPF_JEQ | BPF_K;
#[cfg(test)]
pub(crate) const BPF_JMP_JSET_K: u16 = BPF_JMP | BPF_JSET | BPF_K;
pub(crate) const BPF_MISC_TAX: u16 = BPF_MISC | BPF_TAX;
pub(crate) const BPF_MISC_TXA: u16 = BPF_MISC | BPF_TXA;

pub(crate) const MAX_BPF_INSTRUCTIONS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LoadTarget {
    SyscallNr,
    Arch,
    Generic(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SockFilter {
    pub(crate) code: u16,
    pub(crate) jt: u8,
    pub(crate) jf: u8,
    pub(crate) k: u32,
}

impl SockFilter {
    pub(crate) fn from_bytes(bytes: [u8; size_of::<libc::sock_filter>()]) -> Self {
        Self {
            code: u16::from_ne_bytes([bytes[0], bytes[1]]),
            jt: bytes[2],
            jf: bytes[3],
            k: u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct FilterProgram {
    pub(crate) len: usize,
    pub(crate) filter_ptr: usize,
}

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
