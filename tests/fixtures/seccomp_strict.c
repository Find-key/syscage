#define _GNU_SOURCE

#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int via_syscall = argc > 1 && !strcmp(argv[1], "syscall");
    long result = via_syscall ? syscall(SYS_seccomp, SECCOMP_SET_MODE_STRICT, 0, NULL)
                              : prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT);
    if (result != 0) {
        return 1;
    }

    const char msg[] = "strict mode active\n";
    ssize_t ignored = write(STDOUT_FILENO, msg, sizeof(msg) - 1);
    (void)ignored;

    /* Must call SYS_exit directly; exit_group is disallowed in SECCOMP_MODE_STRICT. */
    syscall(SYS_exit, 0);
    return 0;
}
