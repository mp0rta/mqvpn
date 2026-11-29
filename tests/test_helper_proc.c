// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_helper_proc.c — src/platform/linux/helper_proc.h: a helper program
 * gets stdin, stdout and stderr and none of the other descriptors the
 * process holds.
 */
#undef NDEBUG
#include "helper_proc.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

/* A descriptor above 2 that is NOT close-on-exec, as a TUN fd or a library's
 * /dev/urandom would be. */
static int
open_inheritable(void)
{
    int fd = open("/dev/null", O_RDONLY);
    assert(fd > 2);
    assert((fcntl(fd, F_GETFD) & FD_CLOEXEC) == 0);
    return fd;
}

static void
test_exit_status(void)
{
    const char *const ok[] = {"true", NULL};
    const char *const fail[] = {"false", NULL};
    const char *const missing[] = {"mqvpn-no-such-helper", NULL};
    assert(helper_run(ok, HELPER_OPTS_DEFAULT) == 0);
    assert(helper_run(fail, HELPER_OPTS_DEFAULT) == -1);
    assert(helper_run(missing, HELPER_OPTS_DEFAULT) == -1);
}

/* The helper asks the kernel whether the parent's descriptor exists in it. */
static void
test_helper_does_not_inherit(void)
{
    int fd = open_inheritable();
    char script[64];
    snprintf(script, sizeof(script), "[ ! -e /proc/self/fd/%d ]", fd);
    const char *const argv[] = {"sh", "-c", script, NULL};
    assert(helper_run(argv, HELPER_OPTS_DEFAULT) == 0);
    assert(helper_run(argv, (helper_opts_t){.stdout_fd = -1, .discard_output = 1}) == 0);
    assert(fcntl(fd, F_GETFD) != -1); /* still open in the parent */
    close(fd);
}

static void
test_stdout_fd(void)
{
    int fds[2];
    assert(pipe(fds) == 0);
    const char *const argv[] = {"echo", "route", NULL};
    pid_t pid = helper_spawn(argv, (helper_opts_t){.stdout_fd = fds[1]});
    close(fds[1]);
    assert(pid > 0);

    /* EOF arrives only if the helper holds no other copy of the write end. */
    char out[32] = {0};
    size_t used = 0;
    ssize_t r;
    while ((r = read(fds[0], out + used, sizeof(out) - 1 - used)) > 0)
        used += (size_t)r;
    close(fds[0]);
    assert(helper_wait(pid) == 0);
    assert(strcmp(out, "route\n") == 0);
}

/* The path taken where close_range() is not available. */
static void
test_close_one_by_one(void)
{
    int fd = open_inheritable();
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        helper_close_fds_one_by_one(fd + 1);
        _exit(fcntl(fd, F_GETFD) == -1 && fcntl(STDERR_FILENO, F_GETFD) != -1 ? 0 : 1);
    }
    assert(helper_wait(pid) == 0);
    close(fd);
}

int
main(void)
{
    test_exit_status();
    test_helper_does_not_inherit();
    test_stdout_fd();
    test_close_one_by_one();
    printf("test_helper_proc: all passed\n");
    return 0;
}
