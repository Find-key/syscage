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
struct LineState {
    load_target: Option<LoadTarget>,
    arch: Option<u32>,
}

fn merge_state(slot: &mut Option<LineState>, next: LineState) {
    match slot {
        None => *slot = Some(next),
        Some(existing) => {
            if existing.load_target != next.load_target {
                existing.load_target = None;
            }
            if existing.arch != next.arch {
                existing.arch = None;
            }
        }
    }
}

fn is_little_endian_arch(arch: Option<u32>) -> bool {
    match arch {
        Some(value) => value & AUDIT_ARCH_LE != 0,
        None => cfg!(target_endian = "little"),
    }
}

fn describe_load_target(offset: u32, arch: Option<u32>) -> (String, Option<LoadTarget>) {
    let le = is_little_endian_arch(arch);
    let (first_half, second_half) = if le { ("low", "high") } else { ("high", "low") };

    match offset {
        0 => ("A = sys_number".to_string(), Some(LoadTarget::SyscallNr)),
        4 => ("A = arch".to_string(), Some(LoadTarget::Arch)),
        8 => (
            format!("A = instruction_pointer_{first_half}"),
            Some(LoadTarget::Generic(offset)),
        ),
        12 => (
            format!("A = instruction_pointer_{second_half}"),
            Some(LoadTarget::Generic(offset)),
        ),
        value if value >= 16 => {
            let relative = value - 16;
            let arg_index = relative / 8;
            let arg_half = relative % 8;
            if arg_index < 6 && (arg_half == 0 || arg_half == 4) {
                let half = if arg_half == 0 {
                    first_half
                } else {
                    second_half
                };
                (
                    format!("A = args[{arg_index}]_{half}"),
                    Some(LoadTarget::Generic(offset)),
                )
            } else {
                (
                    format!("A = seccomp_data[{offset}]"),
                    Some(LoadTarget::Generic(offset)),
                )
            }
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

fn syscall_name_for_arch(nr: u32, arch: Option<u32>) -> Option<&'static str> {
    let nr = nr as usize;
    match arch {
        Some(X86_64) => syscalls::x86_64::Sysno::new(nr).map(|s| s.name()),
        Some(I386) => syscalls::x86::Sysno::new(nr).map(|s| s.name()),
        Some(AARCH64) => syscalls::aarch64::Sysno::new(nr).map(|s| s.name()),
        Some(ARM) => syscalls::arm::Sysno::new(nr).map(|s| s.name()),
        Some(RISCV64) => syscalls::riscv64::Sysno::new(nr).map(|s| s.name()),
        None => syscalls::Sysno::new(nr).map(|s| s.name()),
        _ => None,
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

    let total = rules.len();
    let mut decoded = Vec::with_capacity(total);
    let mut incoming: Vec<Option<LineState>> = vec![None; total];
    incoming[0] = Some(LineState {
        load_target: None,
        arch: initial_arch,
    });

    for (line, rule) in rules.iter().copied().enumerate() {
        let state = incoming[line].unwrap_or(LineState {
            load_target: None,
            arch: initial_arch,
        });
        let next_line = line + 1;

        let comment = match rule.code {
            BPF_LD_W_ABS => {
                let (description, next_target) = describe_load_target(rule.k, state.arch);
                if next_line < total {
                    merge_state(
                        &mut incoming[next_line],
                        LineState {
                            load_target: next_target,
                            arch: state.arch,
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
                            arch: state.arch,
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
                            arch: state.arch,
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
                            arch: state.arch,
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
                            arch: state.arch,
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
                            arch: state.arch,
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
                    let true_state = if rule.code == BPF_JMP_JEQ_K
                        && state.load_target == Some(LoadTarget::Arch)
                    {
                        LineState {
                            load_target: state.load_target,
                            arch: Some(rule.k),
                        }
                    } else {
                        state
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
                        merge_state(&mut incoming[target], state);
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
                            arch: state.arch,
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
