#define _GNU_SOURCE

#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
    struct sock_filter invalid[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, 0),
    };
    struct sock_fprog prog = {
        .len = 1,
        .filter = invalid,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0) {
        (void)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
    }

    raise(SIGUSR1);
    return 0;
}
