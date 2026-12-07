// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

/*
 * log_file.h — the CLI's log file (--log-file), for a process with no stderr
 * to read (a Windows service, a macOS LaunchDaemon).
 */
#ifndef MQVPN_LOG_FILE_H
#define MQVPN_LOG_FILE_H

#include <stdint.h>

/* The size at which the CLI's log file moves to <path>.1. */
#define MQVPN_LOG_FILE_MAX_BYTES (1024u * 1024u)

/* Opens path for appending and makes it the process's log sink
 * (mqvpn_log_set_sink): each line gets the stderr prefix. Once a write takes
 * the file past max_bytes, it is renamed to <path>.1 (replacing an older one)
 * and path starts again empty. Call once, before anything else logs.
 * 0, or -1 (path too long or cannot be opened) with nothing changed. */
int mqvpn_log_file_open(const char *path, uint64_t max_bytes);

/* Restores the stderr writer and closes the file. */
void mqvpn_log_file_close(void);

#endif /* MQVPN_LOG_FILE_H */
