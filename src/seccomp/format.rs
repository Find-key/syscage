use nix::errno::Errno;
use std::fmt::Write as _;

use super::bpf::{
    LoadTarget, SockFilter, AARCH64, ARM, AUDIT_ARCH_LE, BPF_ADD, BPF_ALU, BPF_AND, BPF_CLASS_MASK,
    BPF_DIV, BPF_JEQ, BPF_JGE, BPF_JGT, BPF_JMP, BPF_JMP_JA, BPF_JMP_JEQ_K, BPF_JSET, BPF_K,
    BPF_LDX_IMM, BPF_LDX_MEM, BPF_LDX_W_LEN, BPF_LD_IMM, BPF_LD_MEM, BPF_LD_W_ABS, BPF_LD_W_LEN,
    BPF_LSH, BPF_MISC_TAX, BPF_MISC_TXA, BPF_MOD, BPF_MUL, BPF_NEG, BPF_OP_MASK, BPF_OR, BPF_RET_A,
    BPF_RET_K, BPF_RSH, BPF_SRC_MASK, BPF_ST, BPF_STX, BPF_SUB, BPF_X, BPF_XOR, I386, MIPS, MIPS64,
    MIPSEL, MIPSEL64, PPC64, PPC64LE, RISCV32, RISCV64, S390X, X86_64,
};

const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const RESET: &str = "\x1b[0m";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DecodedRule {
    pub(crate) line: usize,
    pub(crate) rule: SockFilter,
    pub(crate) comment: String,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum ArchContext {
    Known(u32),
    #[default]
    Unspecified,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum EndianContext {
    Known(bool),
    #[default]
    Unspecified,
    Ambiguous,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct LineState {
    load_target: Option<LoadTarget>,
    arch: ArchContext,
    endian: EndianContext,
}

impl LineState {
    fn from_initial_arch(initial_arch: Option<u32>) -> Self {
        match initial_arch {
            Some(arch) => Self {
                load_target: None,
                arch: ArchContext::Known(arch),
                endian: EndianContext::Known(arch & AUDIT_ARCH_LE != 0),
            },
            None => Self::default(),
        }
    }
}

fn merge_state(slot: &mut Option<LineState>, next: LineState) {
    match slot {
        None => *slot = Some(next),
        Some(existing) => {
            if existing.load_target != next.load_target {
                existing.load_target = None;
            }
            if existing.arch != next.arch {
                existing.arch = ArchContext::Ambiguous;
            }
            if existing.endian != next.endian {
                existing.endian = EndianContext::Ambiguous;
            }
        }
    }
}

fn known_little_endian(endian: EndianContext) -> Option<bool> {
    match endian {
        EndianContext::Known(le) => Some(le),
        EndianContext::Unspecified => Some(cfg!(target_endian = "little")),
        EndianContext::Ambiguous => None,
    }
}

fn describe_load_target(offset: u32, endian: EndianContext) -> (String, Option<LoadTarget>) {
    let halves =
        known_little_endian(endian).map(|le| if le { ("low", "high") } else { ("high", "low") });

    match offset {
        0 => ("A = sys_number".to_string(), Some(LoadTarget::SyscallNr)),
        4 => ("A = arch".to_string(), Some(LoadTarget::Arch)),
        8 => match halves {
            Some((first_half, _)) => (
                format!("A = instruction_pointer_{first_half}"),
                Some(LoadTarget::Generic(offset)),
            ),
            None => (
                format!("A = seccomp_data[{offset}]"),
                Some(LoadTarget::Generic(offset)),
            ),
        },
        12 => match halves {
            Some((_, second_half)) => (
                format!("A = instruction_pointer_{second_half}"),
                Some(LoadTarget::Generic(offset)),
            ),
            None => (
                format!("A = seccomp_data[{offset}]"),
                Some(LoadTarget::Generic(offset)),
            ),
        },
        value if value >= 16 => {
            let relative = value - 16;
            let arg_index = relative / 8;
            let arg_half = relative % 8;
            if let Some((first_half, second_half)) = halves {
                if arg_index < 6 && (arg_half == 0 || arg_half == 4) {
                    let half = if arg_half == 0 {
                        first_half
                    } else {
                        second_half
                    };
                    return (
                        format!("A = args[{arg_index}]_{half}"),
                        Some(LoadTarget::Generic(offset)),
                    );
                }
            }
            (
                format!("A = seccomp_data[{offset}]"),
                Some(LoadTarget::Generic(offset)),
            )
        }
        _ => (
            format!("A = seccomp_data[{offset}]"),
            Some(LoadTarget::Generic(offset)),
        ),
    }
}

fn describe_return(k: u32) -> String {
    let action = k & libc::SECCOMP_RET_ACTION_FULL;
    let data = k & libc::SECCOMP_RET_DATA;

    match action {
        libc::SECCOMP_RET_ALLOW => "return ALLOW".to_string(),
        libc::SECCOMP_RET_KILL_PROCESS => "return KILL_PROCESS".to_string(),
        libc::SECCOMP_RET_KILL_THREAD => "return KILL".to_string(),
        libc::SECCOMP_RET_TRAP => format!("return TRAP({data})"),
        libc::SECCOMP_RET_ERRNO => {
            let errno = Errno::from_raw(data as i32);
            if data > 0 && errno != Errno::UnknownErrno {
                format!("return ERRNO({data}) [{errno:?}]")
            } else {
                format!("return ERRNO({data})")
            }
        }
        libc::SECCOMP_RET_TRACE => format!("return TRACE({data})"),
        libc::SECCOMP_RET_LOG => format!("return LOG({data})"),
        libc::SECCOMP_RET_USER_NOTIF => format!("return USER_NOTIF({data})"),
        _ => format!("return RAW({k:#010x})"),
    }
}

fn colorize_comment(rule: SockFilter, comment: &str, use_color: bool) -> String {
    if !use_color {
        return comment.to_string();
    }
    if rule.code == BPF_RET_K {
        let action = rule.k & libc::SECCOMP_RET_ACTION_FULL;
        let color = match action {
            libc::SECCOMP_RET_ALLOW => Some(GREEN),
            libc::SECCOMP_RET_KILL_PROCESS | libc::SECCOMP_RET_KILL_THREAD => Some(RED),
            libc::SECCOMP_RET_ERRNO
            | libc::SECCOMP_RET_TRAP
            | libc::SECCOMP_RET_TRACE
            | libc::SECCOMP_RET_LOG
            | libc::SECCOMP_RET_USER_NOTIF => Some(YELLOW),
            _ => None,
        };
        if let Some(color) = color {
            return format!("{color}{comment}{RESET}");
        }
    } else if comment.contains("[out of bounds]") {
        return format!("{RED}{comment}{RESET}");
    }
    comment.to_string()
}

fn syscall_name_for_arch(nr: u32, arch: ArchContext) -> Option<&'static str> {
    let nr = nr as usize;
    match arch {
        ArchContext::Known(X86_64) => syscalls::x86_64::Sysno::new(nr).map(|s| s.name()),
        ArchContext::Known(I386) => syscalls::x86::Sysno::new(nr).map(|s| s.name()),
        ArchContext::Known(AARCH64) => syscalls::aarch64::Sysno::new(nr).map(|s| s.name()),
        ArchContext::Known(ARM) => syscalls::arm::Sysno::new(nr).map(|s| s.name()),
        ArchContext::Known(RISCV64) => syscalls::riscv64::Sysno::new(nr).map(|s| s.name()),
        ArchContext::Unspecified => syscalls::Sysno::new(nr).map(|s| s.name()),
        ArchContext::Ambiguous | ArchContext::Known(_) => None,
    }
}

fn describe_arch_const(k: u32) -> String {
    match k {
        X86_64 => "ARCH_X86_64".to_string(),
        I386 => "ARCH_I386".to_string(),
        AARCH64 => "ARCH_AARCH64".to_string(),
        ARM => "ARCH_ARM".to_string(),
        RISCV64 => "ARCH_RISCV64".to_string(),
        RISCV32 => "ARCH_RISCV32".to_string(),
        MIPS => "ARCH_MIPS".to_string(),
        MIPSEL => "ARCH_MIPSEL".to_string(),
        MIPS64 => "ARCH_MIPS64".to_string(),
        MIPSEL64 => "ARCH_MIPSEL64".to_string(),
        PPC64 => "ARCH_PPC64".to_string(),
        PPC64LE => "ARCH_PPC64LE".to_string(),
        S390X => "ARCH_S390X".to_string(),
        _ => format!("{k:#x}"),
    }
}

fn describe_value(k: u32, state: LineState) -> String {
    match state.load_target {
        Some(LoadTarget::SyscallNr) => syscall_name_for_arch(k, state.arch)
            .map(str::to_string)
            .unwrap_or_else(|| format!("{k:#x}")),
        Some(LoadTarget::Arch) => describe_arch_const(k),
        _ => format!("{k:#x}"),
    }
}

fn format_target(target: Option<usize>, total: usize) -> String {
    match target {
        Some(idx) if idx < total => format!("{idx:04}"),
        Some(idx) => format!("{idx:04} [out of bounds]"),
        None => "<overflow> [out of bounds]".to_string(),
    }
}

fn describe_conditional_jump(
    line: usize,
    total: usize,
    rule: SockFilter,
    positive: String,
    negative: String,
) -> String {
    let true_target = line
        .checked_add(1)
        .and_then(|v| v.checked_add(usize::from(rule.jt)));
    let false_target = line
        .checked_add(1)
        .and_then(|v| v.checked_add(usize::from(rule.jf)));

    match (rule.jt, rule.jf) {
        (0, 0) => format!("if ({positive}) continue"),
        (_, 0) => format!("if ({positive}) goto {}", format_target(true_target, total)),
        (0, _) => format!(
            "if ({negative}) goto {}",
            format_target(false_target, total)
        ),
        _ => format!(
            "if ({positive}) goto {} else goto {}",
            format_target(true_target, total),
            format_target(false_target, total)
        ),
    }
}

fn describe_alu(rule: SockFilter) -> Option<String> {
    let op = rule.code & BPF_OP_MASK;
    let src = rule.code & BPF_SRC_MASK;
    if op == BPF_NEG && src == BPF_K {
        return Some("A = -A".to_string());
    }
    let rhs = match src {
        BPF_K => format!("{:#x}", rule.k),
        BPF_X => "X".to_string(),
        _ => return None,
    };
    let sym = match op {
        BPF_ADD => "+",
        BPF_SUB => "-",
        BPF_MUL => "*",
        BPF_DIV => "/",
        BPF_OR => "|",
        BPF_AND => "&",
        BPF_LSH => "<<",
        BPF_RSH => ">>",
        BPF_MOD => "%",
        BPF_XOR => "^",
        _ => return None,
    };
    Some(format!("A = A {sym} {rhs}"))
}

fn describe_jmp(line: usize, total: usize, rule: SockFilter, state: LineState) -> Option<String> {
    if rule.code == BPF_JMP_JA {
        let target = line
            .checked_add(1)
            .and_then(|v| v.checked_add(rule.k as usize));
        return Some(format!("goto {}", format_target(target, total)));
    }

    let op = rule.code & BPF_OP_MASK;
    let src = rule.code & BPF_SRC_MASK;
    let rhs = match src {
        BPF_K if op == BPF_JSET => format!("{:#x}", rule.k),
        BPF_K => describe_value(rule.k, state),
        BPF_X => "X".to_string(),
        _ => return None,
    };

    let (positive, negative) = match op {
        BPF_JEQ => (format!("A == {rhs}"), format!("A != {rhs}")),
        BPF_JGE => (format!("A >= {rhs}"), format!("A < {rhs}")),
        BPF_JGT => (format!("A > {rhs}"), format!("A <= {rhs}")),
        BPF_JSET => (format!("(A & {rhs}) != 0"), format!("(A & {rhs}) == 0")),
        _ => return None,
    };

    Some(describe_conditional_jump(
        line, total, rule, positive, negative,
    ))
}

pub(crate) fn disassemble_rules(
    rules: &[SockFilter],
    initial_arch: Option<u32>,
) -> Vec<DecodedRule> {
    if rules.is_empty() {
        return Vec::new();
    }

    let initial_state = LineState::from_initial_arch(initial_arch);
    let total = rules.len();
    let mut decoded = Vec::with_capacity(total);
    let mut incoming: Vec<Option<LineState>> = vec![None; total];
    incoming[0] = Some(initial_state);

    for (line, rule) in rules.iter().copied().enumerate() {
        let state = incoming[line].unwrap_or(initial_state);
        let next_line = line + 1;

        let comment = match rule.code {
            BPF_LD_W_ABS => {
                let (description, next_target) = describe_load_target(rule.k, state.endian);
                if next_line < total {
                    merge_state(
                        &mut incoming[next_line],
                        LineState {
                            load_target: next_target,
                            ..state
                        },
                    );
                }
                description
            }
            BPF_LD_W_LEN => {
                if next_line < total {
                    merge_state(
                        &mut incoming[next_line],
                        LineState {
                            load_target: None,
                            ..state
                        },
                    );
                }
                "A = sizeof(seccomp_data)".to_string()
            }
            BPF_LD_IMM => {
                if next_line < total {
                    merge_state(
                        &mut incoming[next_line],
                        LineState {
                            load_target: None,
                            ..state
                        },
                    );
                }
                format!("A = {:#x}", rule.k)
            }
            BPF_LD_MEM => {
                if next_line < total {
                    merge_state(
                        &mut incoming[next_line],
                        LineState {
                            load_target: None,
                            ..state
                        },
                    );
                }
                format!("A = M[{}]", rule.k)
            }
            BPF_LDX_W_LEN => {
                if next_line < total {
                    merge_state(&mut incoming[next_line], state);
                }
                "X = sizeof(seccomp_data)".to_string()
            }
            BPF_LDX_IMM => {
                if next_line < total {
                    merge_state(&mut incoming[next_line], state);
                }
                format!("X = {:#x}", rule.k)
            }
            BPF_LDX_MEM => {
                if next_line < total {
                    merge_state(&mut incoming[next_line], state);
                }
                format!("X = M[{}]", rule.k)
            }
            BPF_ST => {
                if next_line < total {
                    merge_state(&mut incoming[next_line], state);
                }
                format!("M[{}] = A", rule.k)
            }
            BPF_STX => {
                if next_line < total {
                    merge_state(&mut incoming[next_line], state);
                }
                format!("M[{}] = X", rule.k)
            }
            BPF_MISC_TAX => {
                if next_line < total {
                    merge_state(&mut incoming[next_line], state);
                }
                "X = A".to_string()
            }
            BPF_MISC_TXA => {
                if next_line < total {
                    merge_state(
                        &mut incoming[next_line],
                        LineState {
                            load_target: None,
                            ..state
                        },
                    );
                }
                "A = X".to_string()
            }
            BPF_RET_K => describe_return(rule.k),
            BPF_RET_A => "return A".to_string(),
            code if code <= 0xff && (code & BPF_CLASS_MASK) == BPF_ALU => {
                if next_line < total {
                    merge_state(
                        &mut incoming[next_line],
                        LineState {
                            load_target: None,
                            ..state
                        },
                    );
                }
                describe_alu(rule).unwrap_or_else(|| {
                    format!(
                        "raw rule: code={:#06x} jt={} jf={} k={:#010x}",
                        rule.code, rule.jt, rule.jf, rule.k
                    )
                })
            }
            code if code <= 0xff && (code & BPF_CLASS_MASK) == BPF_JMP => {
                if rule.code == BPF_JMP_JA {
                    if let Some(target) = line
                        .checked_add(1)
                        .and_then(|v| v.checked_add(rule.k as usize))
                        .filter(|&idx| idx < total)
                    {
                        merge_state(&mut incoming[target], state);
                    }
                } else {
                    let (true_state, false_state) = if rule.code == BPF_JMP_JEQ_K
                        && state.load_target == Some(LoadTarget::Arch)
                    {
                        let true_branch = LineState {
                            load_target: state.load_target,
                            arch: ArchContext::Known(rule.k),
                            endian: EndianContext::Known(rule.k & AUDIT_ARCH_LE != 0),
                        };
                        let false_branch = if state.arch == ArchContext::Known(rule.k) {
                            LineState {
                                load_target: state.load_target,
                                arch: ArchContext::Ambiguous,
                                endian: EndianContext::Ambiguous,
                            }
                        } else {
                            state
                        };
                        (true_branch, false_branch)
                    } else {
                        (state, state)
                    };

                    if let Some(target) = line
                        .checked_add(1)
                        .and_then(|v| v.checked_add(usize::from(rule.jt)))
                        .filter(|&idx| idx < total)
                    {
                        merge_state(&mut incoming[target], true_state);
                    }
                    if let Some(target) = line
                        .checked_add(1)
                        .and_then(|v| v.checked_add(usize::from(rule.jf)))
                        .filter(|&idx| idx < total)
                    {
                        merge_state(&mut incoming[target], false_state);
                    }
                }

                describe_jmp(line, total, rule, state).unwrap_or_else(|| {
                    format!(
                        "raw rule: code={:#06x} jt={} jf={} k={:#010x}",
                        rule.code, rule.jt, rule.jf, rule.k
                    )
                })
            }
            _ => {
                if next_line < total {
                    merge_state(
                        &mut incoming[next_line],
                        LineState {
                            load_target: None,
                            ..state
                        },
                    );
                }
                format!(
                    "raw rule: code={:#06x} jt={} jf={} k={:#010x}",
                    rule.code, rule.jt, rule.jf, rule.k
                )
            }
        };

        decoded.push(DecodedRule {
            line,
            rule,
            comment,
        });
    }

    decoded
}

pub(crate) fn format_program_with_options(
    rules: &[SockFilter],
    initial_arch: Option<u32>,
    use_color: bool,
) -> String {
    let mut output = String::new();

    writeln!(&mut output).unwrap();
    writeln!(&mut output, " line  CODE  JT   JF      K           COMMENT").unwrap();
    writeln!(
        &mut output,
        "=============================================================="
    )
    .unwrap();

    let decoded = disassemble_rules(rules, initial_arch);
    if decoded.is_empty() {
        writeln!(&mut output, " <empty>").unwrap();
        return output;
    }

    for item in decoded {
        let rendered_comment = colorize_comment(item.rule, &item.comment, use_color);
        writeln!(
            &mut output,
            " {:04}: 0x{:02x} 0x{:02x} 0x{:02x} 0x{:08x}  {}",
            item.line, item.rule.code, item.rule.jt, item.rule.jf, item.rule.k, rendered_comment
        )
        .unwrap();
    }

    output
}

#[cfg(test)]
pub(crate) fn format_program(rules: &[SockFilter]) -> String {
    format_program_with_options(rules, None, false)
}

#[cfg(test)]
mod tests {
    use super::format_program_with_options;
    use crate::seccomp::bpf::{
        SockFilter, AARCH64, BPF_JMP_JEQ_K, BPF_JMP_JSET_K, BPF_LD_W_ABS, BPF_RET_K, I386, PPC64,
        X86_64,
    };

    #[test]
    fn conflicting_arch_join_keeps_raw_syscall_number_instead_of_host_name() {
        let rules = [
            // 0: A = arch
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 4,
            },
            // 1: if (A == ARCH_I386) goto 0004 (join)
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 2,
                jf: 0,
                k: I386,
            },
            // 2: if (A == ARCH_AARCH64) goto 0004 (join) else goto 0003 (kill)
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 1,
                jf: 0,
                k: AARCH64,
            },
            // 3: return KILL
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_KILL_THREAD,
            },
            // 4 (join of I386 & AARCH64): A = sys_number
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
            // 5: compare against 11 -> must remain 0xb, NOT host's munmap/execve/getxattr
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 1,
                jf: 0,
                k: 11,
            },
            // 6: return KILL
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_KILL_THREAD,
            },
            // 7: return ALLOW
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
        ];

        for initial in [None, Some(X86_64), Some(AARCH64)] {
            let output = format_program_with_options(&rules, initial, false);
            assert!(
                output.contains("0005: 0x15 0x01 0x00 0x0000000b  if (A == 0xb) goto 0007"),
                "expected raw syscall number on arch conflict (initial={initial:?}):\n{output}"
            );
        }
    }

    #[test]
    fn consistent_arch_join_still_resolves_target_arch_syscall_name() {
        let rules = [
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 4,
            },
            // 1: if (A == ARCH_I386) goto 0004 else line 2
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 2,
                jf: 0,
                k: I386,
            },
            // 2: redundant branch that also binds I386 and jumps to 4 else line 3 (kill)
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 1,
                jf: 0,
                k: I386,
            },
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_KILL_THREAD,
            },
            // 4 (both incoming edges have Known(I386)): A = sys_number
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 0,
                k: 11,
            },
        ];

        let output = format_program_with_options(&rules, Some(X86_64), false);
        assert!(output.contains("0005: 0x15 0x00 0x00 0x0000000b  if (A == execve) continue"));
    }

    #[test]
    fn false_branch_of_arch_equality_invalidates_known_arch_and_mixed_endian_join_is_neutral() {
        let rules = [
            // 0: A = arch (initial_arch = X86_64)
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 4,
            },
            // 1: if (A == ARCH_X86_64) goto 0004 -> false branch at line 2 cannot assume X86_64
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 2,
                jf: 0,
                k: X86_64,
            },
            // 2 (A != ARCH_X86_64): A = sys_number
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
            // 3: 11 must stay 0xb (not munmap)
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 0,
                jf: 0,
                k: 11,
            },
            // 4: return ALLOW
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
        ];
        let output = format_program_with_options(&rules, Some(X86_64), false);
        assert!(
            output.contains("0003: 0x15 0x00 0x00 0x0000000b  if (A == 0xb) continue"),
            "false branch should not inherit excluded X86_64 arch:\n{output}"
        );

        let mixed_endian = [
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 4,
            },
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 2,
                jf: 0,
                k: PPC64,
            },
            SockFilter {
                code: BPF_JMP_JEQ_K,
                jt: 1,
                jf: 0,
                k: X86_64,
            },
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_KILL_THREAD,
            },
            // 4 (join of big-endian PPC64 and little-endian X86_64): A = seccomp_data[16]
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 16,
            },
        ];
        let mixed_out = format_program_with_options(&mixed_endian, None, false);
        assert!(
            mixed_out.contains("0004: 0x20 0x00 0x00 0x00000010  A = seccomp_data[16]"),
            "mixed-endian join should not guess low/high:\n{mixed_out}"
        );
    }

    #[test]
    fn jset_formats_bitmask_as_hex_even_when_load_target_is_syscall_or_arch() {
        let rules = [
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 0,
            },
            // k = 0x1 is `write` on x86_64, but JSET is a bitmask test.
            SockFilter {
                code: BPF_JMP_JSET_K,
                jt: 2,
                jf: 0,
                k: 0x1,
            },
            SockFilter {
                code: BPF_LD_W_ABS,
                jt: 0,
                jf: 0,
                k: 4,
            },
            // k = 0x8 matches AUDIT_ARCH_MIPS, but JSET is a bitmask test.
            SockFilter {
                code: BPF_JMP_JSET_K,
                jt: 0,
                jf: 0,
                k: 0x8,
            },
            SockFilter {
                code: BPF_RET_K,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
        ];

        let output = format_program_with_options(&rules, Some(X86_64), false);
        assert!(
            output.contains("0001: 0x45 0x02 0x00 0x00000001  if ((A & 0x1) != 0) goto 0004"),
            "JSET on sys_number must keep hex mask:\n{output}"
        );
        assert!(
            output.contains("0003: 0x45 0x00 0x00 0x00000008  if ((A & 0x8) != 0) continue"),
            "JSET on arch must keep hex mask:\n{output}"
        );
    }
}
