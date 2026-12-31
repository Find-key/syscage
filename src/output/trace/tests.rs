use crate::seccomp::bpf::{
    BPF_JMP_JEQ_K, BPF_JMP_JSET_K, BPF_LD_W_ABS, BPF_RET_K, I386, SockFilter, X86_64,
};

fn format_program_with_options(rules: &[SockFilter], arch: Option<u32>, use_color: bool) -> String {
    super::format_program(&crate::seccomp::disassemble_rules(rules, arch), use_color)
}

fn format_program(rules: &[SockFilter]) -> String {
    format_program_with_options(rules, None, false)
}
#[test]
fn format_program_handles_jset_with_bitmask_semantics() {
    let rules = [
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        },
        SockFilter {
            code: BPF_JMP_JSET_K,
            jt: 1,
            jf: 0,
            k: 0x4000_0000,
        },
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        },
    ];

    let output = format_program(&rules);
    assert!(output.contains("0000: 0x20 0x00 0x00 0x00000004  A = arch"));
    assert!(output.contains("if ((A & 0x40000000) != 0) goto 0003"));
}

#[test]
fn format_program_keeps_branch_targets_wide() {
    let mut rules = Vec::new();
    for _ in 0..260 {
        rules.push(SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        });
    }
    rules[258] = SockFilter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: 1,
    };

    let output = format_program(&rules);
    assert!(output.contains("0258: 0x15 0x01 0x00 0x00000001  if (A == 0x1) goto 0260"));
}

#[test]
fn format_program_tracks_arch_context_and_resets_after_alu() {
    use crate::seccomp::bpf::{
        BPF_ALU, BPF_AND, BPF_K, BPF_LD_IMM, BPF_MISC_TAX, BPF_MISC_TXA, BPF_RET_A, BPF_ST, I386,
    };

    let rules = [
        // 0: A = arch
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        },
        // 1: if (A != ARCH_I386) goto 0006
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 4,
            k: I386,
        },
        // 2: A = sys_number
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 3: if (A == execve) goto 0006   (11 is execve on i386, munmap on x86_64)
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 2,
            jf: 0,
            k: 11,
        },
        // 4: A = A & 0xff (clears SyscallNr load_target)
        SockFilter {
            code: BPF_ALU | BPF_AND | BPF_K,
            jt: 0,
            jf: 0,
            k: 0xff,
        },
        // 5: if (A == 0xb) goto 0006 (must NOT decode 0xb as execve after ALU)
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 0,
            k: 11,
        },
        // 6: extra instructions
        SockFilter {
            code: BPF_LD_IMM,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ALLOW,
        },
        SockFilter {
            code: BPF_ST,
            jt: 0,
            jf: 0,
            k: 0,
        },
        SockFilter {
            code: BPF_MISC_TAX,
            jt: 0,
            jf: 0,
            k: 0,
        },
        SockFilter {
            code: BPF_MISC_TXA,
            jt: 0,
            jf: 0,
            k: 0,
        },
        SockFilter {
            code: BPF_RET_A,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];

    let output = format_program(&rules);
    assert!(output.contains("0001: 0x15 0x00 0x04 0x40000003  if (A != ARCH_I386) goto 0006"));
    assert!(output.contains("0003: 0x15 0x02 0x00 0x0000000b  if (A == execve) goto 0006"));
    assert!(output.contains("0004: 0x54 0x00 0x00 0x000000ff  A = A & 0xff"));
    assert!(output.contains("0005: 0x15 0x00 0x00 0x0000000b  if (A == 0xb) continue"));
    assert!(output.contains("0006: 0x00 0x00 0x00 0x7fff0000  A = 0x7fff0000"));
    assert!(output.contains("0007: 0x02 0x00 0x00 0x00000000  M[0] = A"));
    assert!(output.contains("0008: 0x07 0x00 0x00 0x00000000  X = A"));
    assert!(output.contains("0009: 0x87 0x00 0x00 0x00000000  A = X"));
    assert!(output.contains("0010: 0x16 0x00 0x00 0x00000000  return A"));
}

#[test]
fn format_program_rejects_high_byte_opcodes_and_respects_initial_arch_and_color() {
    let rules = [
        // 0: A = sys_number (no arch check in filter; should inherit initial_arch = I386)
        SockFilter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 1: 11 is execve on i386
        SockFilter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: 11,
        },
        // 2: malformed high-byte opcode must decode as raw rule, not ALU
        SockFilter {
            code: 0x0104,
            jt: 0,
            jf: 0,
            k: 1,
        },
        // 3: ERRNO(1) [EPERM]
        SockFilter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: libc::SECCOMP_RET_ERRNO | (libc::EPERM as u32),
        },
    ];

    let colored = format_program_with_options(&rules, Some(I386), true);
    assert!(colored.contains("if (A == execve) goto 0003"));
    assert!(colored.contains("raw rule: code=0x0104"));
    assert!(colored.contains("\x1b[33mreturn ERRNO(1) [EPERM]\x1b[0m"));
}

#[test]
fn tsync_failure_then_success_preserves_event_order_and_status() {
    use super::{CapturedEvent, TraceReport};
    use crate::seccomp::model::{InstallSource, PendingSeccomp, seccomp_flag_u32};
    let rules = vec![SockFilter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: libc::SECCOMP_RET_ALLOW,
    }];
    let tsync_source = InstallSource::SeccompFilter {
        flags: seccomp_flag_u32(libc::SECCOMP_FILTER_FLAG_TSYNC),
    };

    let mut events = Vec::new();
    for (value, loaded) in [(1234, false), (0, true)] {
        let event = PendingSeccomp::Filter {
            source: tsync_source,
            arch: X86_64,
            rules: rules.clone(),
        }
        .complete(1000, value, 0)
        .unwrap();
        assert_eq!(event.status.is_loaded(), loaded);
        let record = CapturedEvent::from(event);
        if !loaded {
            assert!(super::format_status(&record, true).contains("\x1b[31m"));
        }
        events.push(record);
    }
    assert_eq!(events[0].status_detail, "failed (tsync conflict, tid=1234)");
    assert_eq!(events[0].errno, None);
    assert_eq!(events[0].failed_tid, Some(1234));
    assert_eq!(events[1].status, "loaded");
    assert_eq!(events[1].errno, None);
    assert_eq!(events[1].failed_tid, None);

    let json = serde_json::to_string_pretty(&TraceReport {
        binary: "./demo",
        args: &[],
        pid: 1000,
        stopped_after_filter: true,
        timed_out: false,
        filters: &events,
    })
    .unwrap();
    assert!(json.contains("\"status_detail\": \"failed (tsync conflict, tid=1234)\""));
    assert!(json.contains("\"errno\": null"));
    assert!(json.contains("\"failed_tid\": 1234"));
    assert!(json.contains("\"status\": \"loaded\""));
    assert!(json.contains("\"failed_tid\": null"));
}

#[test]
fn policy_rows_wrap_and_align_with_or_without_color() {
    use crate::seccomp::analysis::{Analysis, Call, Quality};
    let calls = ["read", "write", "close", "getpriority", "getpid"]
        .into_iter()
        .enumerate()
        .map(|(nr, name)| Call {
            nr: nr as u32,
            name: Some(name),
            data: None,
            condition: None,
        })
        .collect();
    let mut analysis = Analysis {
        status: Quality::Complete,
        default_action: Some("kill_process".into()),
        default_data: None,
        groups: [("allow", calls)].into(),
        unresolved: Default::default(),
    };
    let table = super::call_rows(&analysis, false, false, 46, false);
    assert_eq!(
        crate::strip_ansi(&super::call_rows(&analysis, false, true, 46, false)),
        table
    );
    assert_eq!(
        table.lines().nth(2).unwrap().find("read"),
        table.lines().nth(3).unwrap().find("close")
    );
    let narrow = super::call_rows(&analysis, false, false, 30, false);
    assert!(!narrow.contains('█'));
    assert!(narrow.lines().all(|line| line.chars().count() <= 30));
    assert!(narrow.contains("ALLOW (5)"));
    analysis.groups.insert(
        "errno",
        vec![Call {
            nr: 42,
            name: Some("connect"),
            data: Some(1),
            condition: None,
        }],
    );
    let wrapped = super::call_rows(&analysis, false, false, 32, false);
    assert!(wrapped.lines().all(|line| line == line.trim_end()));
    let wide = super::call_rows(&analysis, false, false, 68, false);
    assert_eq!(
        crate::strip_ansi(&super::call_rows(&analysis, false, true, 68, false)),
        wide
    );
    assert!(!wide.contains(['█', '░']));
    assert!(wide.contains("connect [#42] → EPERM"));
    assert!(!super::call_rows(&analysis, false, false, 50, false).contains('█'));
    assert!(wide.lines().all(|line| line.chars().count() <= 68));
    analysis.groups.clear();
    assert!(super::call_rows(&analysis, false, false, 68, false).is_empty());
}

#[test]
fn branch_details_preserve_true_and_false_edges_and_argument_width() {
    use crate::seccomp::{analysis::summarize, bpf::PPC64, disassemble_rules};
    let stmt = |code, k| SockFilter {
        code,
        k,
        jt: 0,
        jf: 0,
    };
    let rules = [
        stmt(BPF_LD_W_ABS, 0),
        SockFilter {
            jf: 4,
            ..stmt(BPF_JMP_JEQ_K, 1)
        },
        stmt(BPF_LD_W_ABS, 16),
        SockFilter {
            jf: 1,
            ..stmt(BPF_JMP_JEQ_K, 7)
        },
        stmt(BPF_LD_W_ABS, 24),
        stmt(BPF_RET_K, libc::SECCOMP_RET_ALLOW),
        stmt(BPF_RET_K, libc::SECCOMP_RET_KILL_PROCESS),
    ];
    for (arch, part) in [(X86_64, "low"), (PPC64, "high")] {
        let decoded = disassemble_rules(&rules, Some(arch));
        let analysis = summarize(&decoded, arch);
        let text = super::explain_partial(&analysis, &decoded, 68, false, false);
        assert!(text.contains(&format!("args[0]_{part} == 0x7")));
        assert!(text.contains("true → continue at 0004"));
        assert!(text.contains("false → ALLOW"));
    }
}

#[test]
fn unknown_errno_keeps_its_number_in_both_views() {
    for verbose in [false, true] {
        assert_eq!(super::detail("errno", Some(65535), verbose), " → 65535");
    }
}

#[test]
fn narrow_policy_wraps_conditions_and_unresolved_numbers_without_losing_fields() {
    use crate::seccomp::{analysis::summarize, disassemble_rules};
    let rules = [
        (BPF_LD_W_ABS, 0, 0, 0),
        (BPF_JMP_JEQ_K, 0, 3, 1),
        (BPF_LD_W_ABS, 0, 0, 16),
        (BPF_JMP_JEQ_K, 0, 1, 1),
        (BPF_RET_K, 0, 0, libc::SECCOMP_RET_ALLOW),
        (BPF_RET_K, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
    ]
    .map(|(code, jt, jf, k)| SockFilter { code, jt, jf, k });
    let decoded = disassemble_rules(&rules, Some(X86_64));
    let mut analysis = summarize(&decoded, X86_64);
    for compact in [false, true] {
        if compact {
            analysis.unresolved.extend(4..14);
        }
        for width in 32..=68 {
            let render =
                |color| super::policy(&analysis, &decoded, "x86_64", compact, color, width, false);
            let plain = render(false);
            assert_eq!(plain, crate::strip_ansi(&render(true)));
            assert!(
                plain
                    .lines()
                    .all(|l| l.chars().count() <= width && l == l.trim_end()),
                "{width}: {plain}"
            );
            assert!(plain.contains("Partial") && plain.contains("KILL_PROCESS"));
            if compact {
                assert!(plain.contains("0010") && plain.contains('…'));
            } else {
                assert!(plain.contains("args[0]_low == 0x1"));
            }
        }
    }
}
