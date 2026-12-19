#define _GNU_SOURCE

#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

struct sync_pipes {
    int ready_write;
    int done_read;
};

static void *worker(void *arg) {
    struct sync_pipes *pipes = (struct sync_pipes *)arg;
    struct sock_filter filter[] = {
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return (void *)1;
    }
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0) {
        return (void *)2;
    }

    pid_t tid = (pid_t)syscall(SYS_gettid);
    if (write(pipes->ready_write, &tid, sizeof(tid)) != (ssize_t)sizeof(tid)) {
        return (void *)3;
    }

    char release = 0;
    if (read(pipes->done_read, &release, 1) != 1) {
        return (void *)4;
    }
    return NULL;
}

int main(void) {
    int ready_pipe[2];
    int done_pipe[2];
    if (pipe(ready_pipe) != 0 || pipe(done_pipe) != 0) {
        perror("pipe");
        return 1;
    }

    struct sync_pipes pipes = {
        .ready_write = ready_pipe[1],
        .done_read = done_pipe[0],
    };

    pthread_t th;
    if (pthread_create(&th, NULL, worker, &pipes) != 0) {
        perror("pthread_create");
        return 1;
    }

    pid_t worker_tid = 0;
    if (read(ready_pipe[0], &worker_tid, sizeof(worker_tid)) != (ssize_t)sizeof(worker_tid)) {
        perror("read worker_tid");
        return 1;
    }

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

    long first = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
    printf("conflict_tid=%d first_rc=%ld\n", (int)worker_tid, first);
    fflush(stdout);

    char release = 1;
    if (write(done_pipe[1], &release, 1) != 1) {
        perror("write release");
        return 1;
    }

    void *ret = NULL;
    if (pthread_join(th, &ret) != 0 || ret != NULL) {
        return 1;
    }

    long second = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog);
    printf("second_rc=%ld\n", second);
    return (first == worker_tid && second == 0) ? 0 : 2;
}
