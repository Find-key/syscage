#define _GNU_SOURCE

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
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

int main(void) {
    struct sock_filter filter[] = {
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
    struct sock_fprog program = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return 1;
    }
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program) != 0) {
        return 1;
    }

    return 0;
}
