use super::bpf::{
    AARCH64, BPF_JMP_JEQ_K, BPF_JMP_JSET_K, BPF_LD_W_ABS, BPF_RET_K, I386, PPC64, SockFilter,
    X86_64,
};
use super::disasm::disassemble_rules;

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
        let output = disassemble_rules(&rules, initial);
        assert!(
            output[5].comment == "if (A == 0xb) goto 0007",
            "expected raw syscall number on arch conflict (initial={initial:?}):\n{output:?}"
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

    let output = disassemble_rules(&rules, Some(X86_64));
    assert!(output[5].comment == "if (A == execve) continue");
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
    let output = disassemble_rules(&rules, Some(X86_64));
    assert!(
        output[3].comment == "if (A == 0xb) continue",
        "false branch should not inherit excluded X86_64 arch:\n{output:?}"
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
    let mixed_out = disassemble_rules(&mixed_endian, None);
    assert!(
        mixed_out[4].comment == "A = seccomp_data[16]",
        "mixed-endian join should not guess low/high:\n{mixed_out:?}"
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

    let output = disassemble_rules(&rules, Some(X86_64));
    assert!(
        output[1].comment == "if ((A & 0x1) != 0) goto 0004",
        "JSET on sys_number must keep hex mask:\n{output:?}"
    );
    assert!(
        output[3].comment == "if ((A & 0x8) != 0) continue",
        "JSET on arch must keep hex mask:\n{output:?}"
    );
}

#[test]
fn skipped_load_does_not_change_reachable_syscall_names() {
    use super::bpf::BPF_JMP_JA;
    let rules = [
        (BPF_LD_W_ABS, 0, 0, 0),
        (BPF_JMP_JA, 0, 0, 1),
        (BPF_LD_W_ABS, 0, 0, 4),
        (BPF_JMP_JEQ_K, 1, 0, 1),
        (BPF_RET_K, 0, 0, libc::SECCOMP_RET_KILL_PROCESS),
        (BPF_RET_K, 0, 0, libc::SECCOMP_RET_ALLOW),
    ]
    .map(|(code, jt, jf, k)| SockFilter { code, jt, jf, k });
    let decoded = disassemble_rules(&rules, Some(X86_64));
    assert_eq!(decoded[3].comment, "if (A == write) goto 0005");
}
