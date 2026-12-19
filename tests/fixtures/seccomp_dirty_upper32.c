#define _GNU_SOURCE

#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
    struct sock_filter filter[] = {
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        perror("prctl(PR_SET_NO_NEW_PRIVS)");
        return 1;
    }

    uint64_t dirty_op = (0xdeadbeefULL << 32) | (uint64_t)SECCOMP_SET_MODE_FILTER;
    uint64_t dirty_flags = (0xcafebabeULL << 32) | (uint64_t)SECCOMP_FILTER_FLAG_LOG;
    if (syscall(SYS_seccomp, dirty_op, dirty_flags, &prog) != 0) {
        perror("seccomp(dirty upper32)");
        return 2;
    }

    uint64_t dirty_prctl_opt = (0x12345678ULL << 32) | (uint64_t)PR_SET_SECCOMP;
    if (syscall(SYS_prctl, dirty_prctl_opt, (unsigned long)SECCOMP_MODE_FILTER, &prog, 0, 0) != 0) {
        perror("prctl(dirty upper32)");
        return 3;
    }

    puts("dirty upper32 filters installed");
    return 0;
}
