#define _GNU_SOURCE

#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {
    int ready_pipe[2];
    if (pipe(ready_pipe) != 0) {
        perror("pipe");
        return 1;
    }

    pid_t child = fork();
    if (child < 0) {
        perror("fork");
        return 1;
    }

    if (child == 0) {
        close(ready_pipe[0]);
        char b = 1;
        if (write(ready_pipe[1], &b, 1) != 1) {
            _exit(1);
        }
        close(ready_pipe[1]);

        puts("before_stop");
        fflush(stdout);
        raise(SIGSTOP);
        puts("after_sigcont");
        fflush(stdout);

        struct sock_filter filter[] = {
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
            .filter = filter,
        };
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            _exit(2);
        }
        if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
            _exit(3);
        }
        _exit(0);
    }

    close(ready_pipe[1]);
    char b = 0;
    if (read(ready_pipe[0], &b, 1) != 1) {
        return 1;
    }
    close(ready_pipe[0]);

    usleep(150000);
    puts("sending_sigcont");
    fflush(stdout);
    if (kill(child, SIGCONT) != 0) {
        perror("kill(SIGCONT)");
        return 1;
    }

    int status = 0;
    if (waitpid(child, &status, 0) < 0) {
        perror("waitpid");
        return 1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
