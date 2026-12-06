// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * helper_proc.h — the one place the Linux platform layer starts another
 * program (ip, iptables, resolvectl).
 *
 * A helper gets stdin, stdout and stderr and nothing else. Without that it
 * inherits every descriptor the process holds: the TUN, the path and server
 * sockets, the control API connections, and descriptors libraries opened
 * (BoringSSL's /dev/urandom) that no close-on-exec flag of ours can reach.
 * Closing them in the child covers all of those, including descriptors
 * added later, which a flag at each open() would not.
 *
 * scripts/lint/check_helper_proc.sh keeps fork() and exec*() out of the rest
 * of the Linux and shared POSIX platform sources.
 */
#ifndef MQVPN_HELPER_PROC_H
#define MQVPN_HELPER_PROC_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    int stdout_fd;      /* >= 0: becomes the helper's stdout; -1: inherit ours */
    int discard_output; /* stdout and stderr to /dev/null (wins over stdout_fd) */
} helper_opts_t;

#define HELPER_OPTS_DEFAULT ((helper_opts_t){.stdout_fd = -1})

/* For a kernel before 5.9, or a seccomp filter without close_range. Closes
 * what /proc lists as open, so the cost does not grow with RLIMIT_NOFILE
 * (trying every number takes 0.4 s per helper at a limit of 1048576); only
 * when /proc cannot be read does it try every number below open_max. */
static inline void
helper_close_fds_one_by_one(long open_max)
{
    DIR *d = opendir("/proc/self/fd");
    if (d) {
        const struct dirent *e;
        errno = 0;
        while ((e = readdir(d)) != NULL) {
            int fd = atoi(e->d_name); /* 0 for "." and ".." */
            if (fd >= 3 && fd != dirfd(d)) close(fd);
        }
        int listed_all = errno == 0;
        closedir(d);
        if (listed_all) return;
    }
    for (int fd = 3; fd < open_max; fd++)
        close(fd);
}

/* Child side, between fork() and exec. */
static inline void
helper_close_inherited_fds(long open_max)
{
#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0) return;
#endif
    helper_close_fds_one_by_one(open_max);
}

/* Start argv[0] (looked up in PATH) with argv. Returns the child's pid, or
 * -1 when fork() fails. A helper that cannot be executed exits with 127. */
static inline pid_t
helper_spawn(const char *const argv[], helper_opts_t opts)
{
    long open_max = sysconf(_SC_OPEN_MAX);
    if (open_max < 0) open_max = 1024;

    pid_t pid = fork();
    if (pid != 0) return pid;

    if (opts.discard_output) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
        }
    } else if (opts.stdout_fd >= 0) {
        if (dup2(opts.stdout_fd, STDOUT_FILENO) < 0) _exit(127);
    }
    helper_close_inherited_fds(open_max);
    execvp(argv[0], (char *const *)argv);
    _exit(127);
}

/* Wait for a helper. Returns its exit status, -1 if it did not exit. */
static inline int
helper_wait_status(pid_t pid)
{
    int status = 0;
    while (waitpid(pid, &status, 0) < 0)
        if (errno != EINTR) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Wait for a helper. Returns 0 if it exited with status 0, -1 otherwise. */
static inline int
helper_wait(pid_t pid)
{
    return helper_wait_status(pid) == 0 ? 0 : -1;
}

/* Run a helper to completion. Returns 0 if it exited with status 0. */
static inline int
helper_run(const char *const argv[], helper_opts_t opts)
{
    pid_t pid = helper_spawn(argv, opts);
    return pid < 0 ? -1 : helper_wait(pid);
}

#endif /* MQVPN_HELPER_PROC_H */
