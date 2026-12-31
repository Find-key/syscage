#define _GNU_SOURCE

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define HOST_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__i386__)
#define HOST_AUDIT_ARCH AUDIT_ARCH_I386
#elif defined(__aarch64__)
#define HOST_AUDIT_ARCH AUDIT_ARCH_AARCH64
#elif defined(__arm__)
#define HOST_AUDIT_ARCH AUDIT_ARCH_ARM
#elif defined(__riscv) && (__riscv_xlen == 64)
#define HOST_AUDIT_ARCH AUDIT_ARCH_RISCV64
#else
#error "Unsupported host architecture for seccomp fixture"
#endif

// One executable for single-install filters. Each invocation is a fresh process.
#define PROGRAM(rules) ((struct sock_fprog){sizeof(rules) / sizeof((rules)[0]), rules})

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "prctl";
    struct sock_filter allow[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned int)offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HOST_AUDIT_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_filter complex[] = {
        /* 0: A = arch */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned int)offsetof(struct seccomp_data, arch)),
        /* 1: if (A != HOST_AUDIT_ARCH) goto 0007 */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, HOST_AUDIT_ARCH, 0, 5),
        /* 2: A = args[0]_low */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (unsigned int)offsetof(struct seccomp_data, args[0])),
        /* 3: M[0] = A */
        BPF_STMT(BPF_ST, 0),
        /* 4: A = A & 0xff */
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xff),
        /* 5: if (A > 0xff) goto 0007 */
        BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, 0xff, 1, 0),
        /* 6: return ALLOW */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        /* 7: return ERRNO(EACCES) */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
    };
    struct sock_filter jset[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000U, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_filter invalid[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("PR_SET_NO_NEW_PRIVS");
        return 1;
    }
    struct sock_fprog program = PROGRAM(allow);
    if (!strcmp(mode, "prctl") || !strcmp(mode, "wait")) {
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0) {
            perror("PR_SET_SECCOMP");
            return 1;
        }
        puts("installed via prctl");
        if (!strcmp(mode, "wait")) sleep(10);
        return 0;
    }

    unsigned int flags = 0;
    if (!strcmp(mode, "tsync")) {
        flags = SECCOMP_FILTER_FLAG_TSYNC;
    } else if (!strcmp(mode, "complex")) {
        program = PROGRAM(complex);
    } else if (!strcmp(mode, "jset")) {
        program = PROGRAM(jset);
    } else if (!strcmp(mode, "invalid") || !strcmp(mode, "signal")) {
        // A program without a terminating RET must be rejected.
        if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &PROGRAM(invalid)) != -1 ||
            errno != EINVAL) return 1;
        if (!strcmp(mode, "signal")) raise(SIGUSR1);
        return 0;
    } else {
        fprintf(stderr, "Unknown filter: %s\n", mode);
        return 2;
    }
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &program) != 0) {
        perror("seccomp");
        return 1;
    }
    return 0;
}
