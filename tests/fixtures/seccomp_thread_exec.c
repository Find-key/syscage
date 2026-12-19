#define _GNU_SOURCE

#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static const char *g_self_path = NULL;

static void *exec_worker(void *arg) {
    (void)arg;
    char *const new_argv[] = { (char *)g_self_path, "--after-exec", NULL };
    execv(g_self_path, new_argv);
    perror("execv");
    _exit(1);
}

int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "--after-exec") == 0) {
        printf("post_exec_pid=%d post_exec_tid=%ld\n",
               (int)getpid(),
               (long)syscall(SYS_gettid));
        fflush(stdout);

        struct sock_filter filter[] = {
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = {
            .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
            .filter = filter,
        };
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            perror("prctl");
            return 1;
        }
        if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
            perror("seccomp");
            return 2;
        }
        puts("post_exec_filter_installed");
        return 0;
    }

    g_self_path = argv[0];
    printf("pre_exec_pid=%d\n", (int)getpid());
    fflush(stdout);

    pthread_t th;
    if (pthread_create(&th, NULL, exec_worker, NULL) != 0) {
        perror("pthread_create");
        return 1;
    }
    pause();
    return 1;
}
