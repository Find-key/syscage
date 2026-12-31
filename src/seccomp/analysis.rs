//! Summarize one filter for the audit architecture observed at installation.
//! A syscall equality splits one number from the remaining domain. Following
//! its taken path with a concrete number avoids counting shared returns twice.
use super::{bpf::*, model::DecodedRule, syscall};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Debug, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Quality {
    Complete,
    Partial,
    Unsupported,
}

#[derive(Serialize, Debug)]
pub(crate) struct Call {
    pub nr: u32,
    pub name: Option<&'static str>,
    pub data: Option<u32>,
    #[serde(skip)]
    pub condition: Option<Condition>,
}

#[derive(Debug)]
pub(crate) struct Condition {
    pub pc: usize,
    pub offset: u32,
    pub arch: u32,
}

#[derive(Serialize, Debug)]
pub(crate) struct Analysis {
    pub status: Quality,
    pub default_action: Option<String>,
    pub default_data: Option<u32>,
    pub groups: BTreeMap<&'static str, Vec<Call>>,
    pub unresolved: BTreeSet<usize>,
}

#[derive(Clone, Copy)]
enum Acc {
    Known(u32),
    Number,
    Argument(u32),
}

enum Decision {
    Return(&'static str, Option<u32>),
    Conditional(Condition),
    Unresolved(usize),
}

fn action(k: u32, pc: usize) -> Decision {
    let data = Some(k & libc::SECCOMP_RET_DATA);
    use Decision::Return;
    match k & libc::SECCOMP_RET_ACTION_FULL {
        libc::SECCOMP_RET_ALLOW => Return("allow", None),
        libc::SECCOMP_RET_KILL_THREAD => Return("kill_thread", None),
        libc::SECCOMP_RET_KILL_PROCESS => Return("kill_process", None),
        libc::SECCOMP_RET_ERRNO => Return("errno", data),
        libc::SECCOMP_RET_TRAP => Return("trap", data),
        libc::SECCOMP_RET_TRACE => Return("trace", data),
        libc::SECCOMP_RET_LOG => Return("log", data),
        libc::SECCOMP_RET_USER_NOTIF => Return("user_notif", data),
        _ => Decision::Unresolved(pc),
    }
}

// Only follow known forward edges. A jump on an argument cannot establish an
// unconditional action. Unknown instructions never imply a default ALLOW.
fn walk(
    rules: &[DecodedRule],
    arch: u32,
    nr: Option<u32>,
    candidates: &mut BTreeSet<u32>,
    budget: &mut usize,
) -> Decision {
    let mut acc = Acc::Known(0);
    // Classic BPF has 16 scratch words, local to one execution path.
    let mut scratch = [None; 16];
    let mut pc = 0;
    while let Some(line) = rules.get(pc) {
        if *budget == 0 {
            return Decision::Unresolved(pc);
        }
        *budget -= 1;
        let r = line.rule;
        let mut skip = 0;
        match r.code {
            BPF_LD_W_ABS => {
                acc = match r.k {
                    0 => nr.map_or(Acc::Number, Acc::Known),
                    4 => Acc::Known(arch),
                    8..=60 if r.k % 4 == 0 => Acc::Argument(r.k),
                    _ => return Decision::Unresolved(pc),
                }
            }
            BPF_LD_IMM => acc = Acc::Known(r.k),
            BPF_ST => {
                let Some(slot) = scratch.get_mut(r.k as usize) else {
                    return Decision::Unresolved(pc);
                };
                *slot = Some(acc);
            }
            BPF_LD_MEM => {
                let Some(&Some(saved)) = scratch.get(r.k as usize) else {
                    return Decision::Unresolved(pc);
                };
                acc = saved;
            }
            BPF_RET_A => {
                return match acc {
                    Acc::Known(value) => action(value, pc),
                    _ => Decision::Unresolved(pc),
                };
            }
            BPF_RET_K => return action(r.k, pc),
            BPF_JMP_JA => skip = r.k as usize,
            op if [BPF_JEQ, BPF_JGT, BPF_JGE, BPF_JSET]
                .iter()
                .any(|code| op == (BPF_JMP | code)) =>
            {
                let taken = match acc {
                    Acc::Known(value) => match op & BPF_OP_MASK {
                        BPF_JEQ => value == r.k,
                        BPF_JGT => value > r.k,
                        BPF_JGE => value >= r.k,
                        _ => value & r.k != 0,
                    },
                    _ if r.jt == r.jf => false,
                    Acc::Number if op == BPF_JMP_JEQ_K => {
                        candidates.insert(r.k);
                        false
                    }
                    Acc::Argument(offset) => {
                        return Decision::Conditional(Condition { pc, offset, arch });
                    }
                    Acc::Number => return Decision::Unresolved(pc),
                };
                skip = usize::from(if taken { r.jt } else { r.jf });
            }
            _ => return Decision::Unresolved(pc),
        }
        if skip >= rules.len() - pc - 1 {
            return Decision::Unresolved(pc);
        }
        pc += 1 + skip;
    }
    Decision::Unresolved(pc)
}

pub(crate) fn summarize(rules: &[DecodedRule], arch: u32) -> Analysis {
    let mut result = Analysis {
        status: Quality::Complete,
        default_action: None,
        default_data: None,
        groups: BTreeMap::new(),
        unresolved: BTreeSet::new(),
    };
    let mut numbers = BTreeSet::new();
    // Bound repeated traversal even for very long chains of comparisons.
    let mut budget = 1_000_000;
    match walk(rules, arch, None, &mut numbers, &mut budget) {
        Decision::Return(kind, data) => {
            result.default_action = Some(kind.to_owned());
            result.default_data = data;
        }
        Decision::Conditional(Condition { pc, .. }) | Decision::Unresolved(pc) => {
            result.unresolved.insert(pc);
        }
    }
    for nr in numbers {
        let (kind, data, condition) =
            match walk(rules, arch, Some(nr), &mut BTreeSet::new(), &mut budget) {
                Decision::Return(kind, data) => (kind, data, None),
                Decision::Conditional(condition) => {
                    result.unresolved.insert(condition.pc);
                    ("conditional", None, Some(condition))
                }
                Decision::Unresolved(pc) => {
                    result.unresolved.insert(pc);
                    ("unknown", None, None)
                }
            };
        result.groups.entry(kind).or_default().push(Call {
            nr,
            name: syscall::name(nr, arch),
            data,
            condition,
        });
    }
    if !result.unresolved.is_empty() {
        result.status = if result.default_action.is_none() && result.groups.is_empty() {
            Quality::Unsupported
        } else {
            Quality::Partial
        };
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn analyze(program: &[(u16, u8, u8, u32)], arch: u32) -> Analysis {
        let rules = program
            .iter()
            .map(|&(code, jt, jf, k)| SockFilter { code, jt, jf, k })
            .collect::<Vec<_>>();
        summarize(&crate::seccomp::disassemble_rules(&rules, Some(arch)), arch)
    }

    #[test]
    fn skip_other_architectures_and_deduplicate_repeated_numbers() {
        let program = [
            (BPF_LD_W_ABS, 0, 0, 4),
            (BPF_JMP_JEQ_K, 1, 0, X86_64),
            (BPF_RET_K, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
            (BPF_LD_W_ABS, 0, 0, 0),
            (BPF_JMP_JEQ_K, 2, 0, 1),
            (BPF_JMP_JEQ_K, 0, 0, 1),
            (BPF_RET_K, 0, 0, libc::SECCOMP_RET_ERRNO | 13),
            (BPF_RET_K, 0, 0, libc::SECCOMP_RET_ALLOW),
        ];
        let a = analyze(&program, X86_64);
        assert_eq!(a.status, Quality::Complete);
        assert_eq!(a.default_action.as_deref(), Some("errno"));
        assert_eq!(a.default_data, Some(13));
        assert_eq!(a.groups["allow"].len(), 1);
        assert_eq!(a.groups["allow"][0].name, Some("write"));
        let b = analyze(&program, I386);
        assert!(b.groups.is_empty());
        assert_eq!(b.default_action.as_deref(), Some("kill_process"));
    }

    #[test]
    fn restored_number_and_constant_return_keep_their_meanings() {
        let result = analyze(
            &[
                (BPF_LD_W_ABS, 0, 0, 0),
                (BPF_ST, 0, 0, 15),
                (BPF_LD_IMM, 0, 0, 12),
                (BPF_LD_MEM, 0, 0, 15),
                (BPF_JMP_JEQ_K, 1, 0, 1),
                (BPF_RET_K, 0, 0, libc::SECCOMP_RET_ALLOW),
                (BPF_LD_IMM, 0, 0, libc::SECCOMP_RET_ERRNO | 13),
                (BPF_RET_A, 0, 0, 0),
            ],
            X86_64,
        );
        assert_eq!(result.status, Quality::Complete);
        assert_eq!(result.default_action.as_deref(), Some("allow"));
        assert_eq!(result.groups["errno"][0].nr, 1);
        assert_eq!(result.groups["errno"][0].data, Some(13));
    }

    #[test]
    fn unsupported_paths_do_not_create_a_default_or_an_allow() {
        for op in [
            (BPF_ST, 0, 0, 16),
            (BPF_LD_MEM, 0, 0, 0),
            (BPF_LD_MEM, 0, 0, u32::MAX),
            (BPF_JMP_JA, 0, 0, u32::MAX),
            (BPF_JMP_JSET_K, 0, 1, 1),
            (BPF_RET_A, 0, 0, 0),
        ] {
            let result = analyze(
                &[
                    (BPF_LD_W_ABS, 0, 0, 0),
                    op,
                    (BPF_RET_K, 0, 0, libc::SECCOMP_RET_ALLOW),
                ],
                X86_64,
            );
            assert_eq!(result.status, Quality::Unsupported);
            assert!(result.groups.is_empty());
            assert!(result.default_action.is_none());
            assert!(result.unresolved.contains(&1));
        }
    }
}
