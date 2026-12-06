// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * test_log_file.c — the log-file sink (src/platform/common/log_file.c):
 * lines land in the file with the stderr prefix, and a file past max_bytes
 * is moved to <path>.1 (one generation) and started again.
 */
#undef NDEBUG
#include "log_file.h"
#include "log.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#  include <sys/stat.h>
#endif

#define PATH "test_log_file.tmp.log"
#define MAX  200

static long
file_size(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    fseek(fp, 0, SEEK_END);
    long n = ftell(fp);
    fclose(fp);
    return n;
}

static int
file_has(const char *path, const char *needle)
{
    char buf[4096];
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

/* VPN logs carry server addresses and local IPs: owner and group only.
 * Windows relies on the administrators-only log folder instead. */
static void
assert_private_mode(const char *path)
{
#ifndef _WIN32
    struct stat st;
    assert(stat(path, &st) == 0);
    assert((st.st_mode & 0777) == 0640);
#else
    (void)path;
#endif
}

int
main(void)
{
    remove(PATH);
    remove(PATH ".1");
#ifndef _WIN32
    umask(0); /* so the mode seen is the creation mode itself */
#endif

    assert(mqvpn_log_file_open(PATH, MAX) == 0);
    assert_private_mode(PATH);
    LOG_INF("first line");
    assert(file_has(PATH, "[INF] first line")); /* Windows ends it with CRLF */
    assert(file_size(PATH ".1") < 0);           /* nothing rotated yet */

    /* each line is about 40 bytes: well past MAX */
    char line[64];
    for (int i = 0; i < 20; i++)
        LOG_WRN("line %02d xxxxxxxxxxxxxxxx", i);
    snprintf(line, sizeof(line), "[WRN] line %02d", 19);

    long one = file_size(PATH ".1");
    long cur = file_size(PATH);
    assert(one > MAX);                   /* rotated once the file passed MAX */
    assert(cur >= 0 && cur <= MAX + 64); /* at most MAX plus one line */
    assert(file_has(PATH, line));        /* the newest line is in <path> */
    assert(!file_has(PATH ".1", line));
    assert_private_mode(PATH); /* the file started again after the move */
    assert(file_size(PATH ".2") < 0 && file_size(PATH ".1.1") < 0); /* one generation */

    /* after close, lines go to stderr again and the file is left alone */
    mqvpn_log_file_close();
    long before = file_size(PATH);
    LOG_INF("after close");
    assert(file_size(PATH) == before);

    /* a path that cannot be opened is an error, not a crash */
    assert(mqvpn_log_file_open("no-such-dir/x/y.log", MAX) < 0);

    remove(PATH);
    remove(PATH ".1");
    printf("test_log_file: ok\n");
    return 0;
}
