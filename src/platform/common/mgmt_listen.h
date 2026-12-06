// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * mgmt_listen.h — OS-neutral management endpoint listener.
 *
 * The implementation lives in platform/posix (AF_UNIX socket file) and
 * platform/windows. The listener owns the endpoint's name on disk: it never
 * removes anything it did not create.
 */
#ifndef MQVPN_MGMT_LISTEN_H
#define MQVPN_MGMT_LISTEN_H

#include <stddef.h>
#include <event2/util.h> /* evutil_socket_t (header only) */

typedef struct {
    const char *path;  /* resolved endpoint path */
    int mode;          /* POSIX: socket file mode, e.g. 0660. Windows: ignored */
    const char *group; /* POSIX: NULL/"" = the process's own group. Windows: a
                        * local group whose members may connect; NULL/"" or
                        * one not found = administrators only */
} mgmt_listen_opts_t;

typedef struct mgmt_listen mgmt_listen_t;

/*
 * Order (each step only after the previous one succeeded):
 *   1. create the missing parent directories (0755 whatever the umask);
 *      refuse a parent directory owned by anyone but root or the process's
 *      user, or writable by group or others
 *   2. open <path>.lock and take flock(LOCK_EX|LOCK_NB); a held lock means
 *      another endpoint owns the path. A lock file that is neither empty nor
 *      a record is someone else's file: failure, left untouched
 *   3. stale check with lstat(path): absent is fine; a socket whose
 *      (st_dev, st_ino) equals the record in the lock file and that refuses
 *      connections is ours from a previous run and is unlinked; anything
 *      else is a failure and is left untouched
 *   4. socket + bind
 *   5. immediately record the socket's "%llu %llu\n" (st_dev st_ino) in the
 *      lock file, so a crash before listen is still recognised next time
 *   6. chmod(mode), chown(-1, gid): the given group, else the process's own
 *      (an unknown group is a warning, not a failure)
 *   7. listen
 * On failure returns NULL with a reason in errbuf, releases the lock and
 * unlinks the socket only if step 4 created it.
 * Windows (platform/windows): the lock is a share-mode-0 open of the same
 * file, the identity is the volume serial and file index ("%lu %llu\n"), a
 * stale socket is recognised by its AF_UNIX reparse tag plus that record (no
 * connect probe), and steps 1 and 6 set a SYSTEM/Administrators DACL on the
 * default directory and on the socket instead of mode and group (the
 * socket's DACL also lets a local SocketGroup connect).
 * Steps 3 and 6 reach the socket by name, so step 1 guarantees that nobody
 * else can swap that name under the listener.
 */
mgmt_listen_t *mgmt_listen_open(const mgmt_listen_opts_t *opts, char *errbuf,
                                size_t errlen);
evutil_socket_t mgmt_listen_fd(const mgmt_listen_t *l);

/*
 * Close the fd, unlink the path only when it is still the recorded socket,
 * truncate and release the lock, free. The lock file itself stays.
 */
void mgmt_listen_close(mgmt_listen_t *l);

#ifdef _WIN32
#  include <wchar.h>
/*
 * Windows: the directory dir (its parent must exist) with the DACL of the
 * default endpoint directory (SYSTEM and Administrators only): created with
 * it, or verified when it exists. 0, or -1 with a reason in errbuf.
 */
int mgmt_win_ensure_managed_dir(const wchar_t *dir, char *errbuf, size_t errlen);
#endif

#endif /* MQVPN_MGMT_LISTEN_H */
