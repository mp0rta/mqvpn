// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

#include "log_file.h"
#include "log.h"

#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#  include <windows.h>
#else
#  include <fcntl.h>
#  include <pthread.h>
#  include <unistd.h>
#endif

/* The sink runs on whichever thread logs, and the Windows TUN reader thread
 * logs (tun_wintun.c), so the file and its rotation are under one lock. */
#ifdef _WIN32
static SRWLOCK g_lock = SRWLOCK_INIT;
#  define LOCK()   AcquireSRWLockExclusive(&g_lock)
#  define UNLOCK() ReleaseSRWLockExclusive(&g_lock)
#else
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
#  define LOCK()   pthread_mutex_lock(&g_lock)
#  define UNLOCK() pthread_mutex_unlock(&g_lock)
#endif

static FILE *g_fp;
static char g_path[1024]; /* "" = closed */
static char g_path1[sizeof(g_path) + 2];
static uint64_t g_max;

/* Append mode, not inherited by the helper processes the platforms run.
 * 0640: the log carries server addresses and local IPs. */
static FILE *
open_append(const char *path)
{
#ifdef _WIN32
    return fopen(path, "aN");
#else
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0640);
    if (fd < 0) return NULL;
    FILE *fp = fdopen(fd, "a");
    if (!fp) close(fd);
    return fp;
#endif
}

static int
move_replace(const char *from, const char *to)
{
#ifdef _WIN32
    /* the path is in the C runtime's narrow encoding, the ANSI code page */
    wchar_t wf[MAX_PATH], wt[MAX_PATH];
    if (!MultiByteToWideChar(CP_ACP, 0, from, -1, wf, MAX_PATH) ||
        !MultiByteToWideChar(CP_ACP, 0, to, -1, wt, MAX_PATH))
        return -1;
    return MoveFileExW(wf, wt, MOVEFILE_REPLACE_EXISTING) ? 0 : -1;
#else
    return rename(from, to);
#endif
}

/* Never logs: a failure here would only come back into this sink. */
static void
file_sink(mqvpn_log_level_t level, const char *msg, void *ctx)
{
    (void)ctx;
    LOCK();
    if (!g_fp && g_path[0]) g_fp = open_append(g_path); /* a failed reopen */
    if (!g_fp) {
        UNLOCK();
        mqvpn_log_stderr(level, msg);
        return;
    }
    mqvpn_log_fprint(g_fp, level, msg);
    fflush(g_fp);
    long pos = ftell(g_fp);
    if (pos > 0 && (uint64_t)pos > g_max) {
        fclose(g_fp);
        /* a failed rename (Windows: another process has the file open) leaves
         * the file to grow; the next line tries again */
        (void)move_replace(g_path, g_path1);
        g_fp = open_append(g_path);
    }
    UNLOCK();
}

int
mqvpn_log_file_open(const char *path, uint64_t max_bytes)
{
    if (strlen(path) >= sizeof(g_path)) return -1;
    FILE *fp = open_append(path);
    if (!fp) return -1;
    LOCK();
    g_fp = fp;
    snprintf(g_path, sizeof(g_path), "%s", path);
    snprintf(g_path1, sizeof(g_path1), "%s.1", path);
    g_max = max_bytes;
    UNLOCK();
    mqvpn_log_set_sink(file_sink, NULL);
    return 0;
}

void
mqvpn_log_file_close(void)
{
    mqvpn_log_set_sink(NULL, NULL);
    LOCK();
    if (g_fp) fclose(g_fp);
    g_fp = NULL;
    g_path[0] = '\0';
    UNLOCK();
}
